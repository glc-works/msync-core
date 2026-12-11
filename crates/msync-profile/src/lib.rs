//! Unlimited N-profile registry, Argon2id PIN hashing & stealth PIN routing, sync namespace
//! resolution, and XChaCha20-Poly1305 E2E payload encryption for private profiles.

use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use ulid::Ulid;

pub const DEFAULT_PROFILE_ID: &str = "default";
const E2E_ENVELOPE_MAGIC: &[u8; 4] = b"MSE1";
const NONCE_LEN: usize = 24;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("Profile not found: {0}")]
    NotFound(String),
    #[error("Cannot delete or hide the default profile")]
    DefaultProfileProtected,
    #[error("PIN must be at least 4 characters")]
    PinTooShort,
    #[error("Password hashing error: {0}")]
    Hash(String),
    #[error("E2E encryption failed")]
    EncryptFailed,
    #[error("E2E decryption failed (wrong key or corrupted payload)")]
    DecryptFailed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthPolicy {
    #[default]
    None,
    BiometricOrDevice,
    AppPin,
    BiometricOrPin,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NsfwPolicy {
    #[default]
    Block,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileConfig {
    pub profile_id: String,
    pub display_name: String,
    #[serde(default)]
    pub auth_policy: AuthPolicy,
    #[serde(default)]
    pub is_hidden: bool,
    #[serde(default)]
    pub nsfw_policy: NsfwPolicy,
    #[serde(default)]
    pub flag_secure: bool,
    #[serde(default)]
    pub auto_lock_seconds: u32,
    #[serde(default)]
    pub e2e_encrypted_sync: bool,
    /// PHC-formatted Argon2id hash (unique random salt per profile). Never serialize raw PINs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_hash: Option<String>,
}

impl ProfileConfig {
    pub fn default_profile() -> Self {
        Self {
            profile_id: DEFAULT_PROFILE_ID.to_string(),
            display_name: "Main".to_string(),
            auth_policy: AuthPolicy::None,
            is_hidden: false,
            nsfw_policy: NsfwPolicy::Block,
            flag_secure: false,
            auto_lock_seconds: 0,
            e2e_encrypted_sync: false,
            pin_hash: None,
        }
    }

    pub fn new_custom(display_name: impl Into<String>) -> Self {
        Self {
            profile_id: format!("prof_{}", Ulid::new()),
            display_name: display_name.into(),
            auth_policy: AuthPolicy::None,
            is_hidden: false,
            nsfw_policy: NsfwPolicy::Block,
            flag_secure: false,
            auto_lock_seconds: 0,
            e2e_encrypted_sync: false,
            pin_hash: None,
        }
    }

    /// Returns the remote sync root prefix for this profile.
    ///
    /// The `default` profile keeps the root `devices/` namespace for 100% backward compatibility
    /// with existing `mihon-sync` Android peers; every additional profile is isolated under
    /// `profiles/<profileId>/devices/`.
    pub fn sync_devices_prefix(&self) -> String {
        if self.profile_id == DEFAULT_PROFILE_ID {
            "devices".to_string()
        } else {
            format!("profiles/{}/devices", self.profile_id)
        }
    }

    pub fn set_pin(&mut self, raw_pin: &str) -> Result<(), ProfileError> {
        let pin = raw_pin.trim();
        if pin.len() < 4 {
            return Err(ProfileError::PinTooShort);
        }
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default()
            .hash_password(pin.as_bytes(), &salt)
            .map_err(|e| ProfileError::Hash(e.to_string()))?
            .to_string();
        self.pin_hash = Some(hash);
        if self.auth_policy == AuthPolicy::None {
            self.auth_policy = AuthPolicy::BiometricOrPin;
        }
        Ok(())
    }

    pub fn verify_pin(&self, candidate_pin: &str) -> bool {
        let Some(ref stored) = self.pin_hash else {
            return false;
        };
        let Ok(parsed) = PasswordHash::new(stored) else {
            return false;
        };
        Argon2::default()
            .verify_password(candidate_pin.trim().as_bytes(), &parsed)
            .is_ok()
    }
}

/// Manages an arbitrary number ($N \ge 1$) of isolated profiles on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileRegistry {
    pub profiles: Vec<ProfileConfig>,
    pub active_profile_id: String,
}

impl Default for ProfileRegistry {
    fn default() -> Self {
        Self {
            profiles: vec![ProfileConfig::default_profile()],
            active_profile_id: DEFAULT_PROFILE_ID.to_string(),
        }
    }
}

impl ProfileRegistry {
    pub fn visible_profiles(&self) -> Vec<&ProfileConfig> {
        self.profiles.iter().filter(|p| !p.is_hidden).collect()
    }

    pub fn active_profile(&self) -> &ProfileConfig {
        static FALLBACK_DEFAULT: std::sync::OnceLock<ProfileConfig> = std::sync::OnceLock::new();
        self.profiles
            .iter()
            .find(|p| p.profile_id == self.active_profile_id)
            .or_else(|| self.profiles.first())
            .unwrap_or_else(|| FALLBACK_DEFAULT.get_or_init(ProfileConfig::default_profile))
    }

    pub fn add_profile(&mut self, mut config: ProfileConfig) -> String {
        if config.profile_id == DEFAULT_PROFILE_ID {
            config.profile_id = format!("prof_{}", Ulid::new());
        }
        let id = config.profile_id.clone();
        self.profiles.push(config);
        id
    }

    pub fn remove_profile(&mut self, profile_id: &str) -> Result<(), ProfileError> {
        if profile_id == DEFAULT_PROFILE_ID {
            return Err(ProfileError::DefaultProfileProtected);
        }
        let before = self.profiles.len();
        self.profiles.retain(|p| p.profile_id != profile_id);
        if self.profiles.len() == before {
            return Err(ProfileError::NotFound(profile_id.to_string()));
        }
        if self.active_profile_id == profile_id {
            self.active_profile_id = DEFAULT_PROFILE_ID.to_string();
        }
        Ok(())
    }

    /// Resolves a stealth/PIN unlock attempt across ALL profiles (visible and hidden) without
    /// disclosing how many hidden profiles exist.
    pub fn unlock_by_pin(&mut self, candidate_pin: &str) -> Option<&ProfileConfig> {
        let matched_id = self
            .profiles
            .iter()
            .find(|p| p.verify_pin(candidate_pin))
            .map(|p| p.profile_id.clone())?;
        self.active_profile_id = matched_id;
        Some(self.active_profile())
    }

    /// Locks the current profile if it requires auth (e.g., on app background / screen off)
    /// and returns immediately to the safe `default` profile.
    pub fn auto_lock_to_default(&mut self) -> bool {
        if self.active_profile().auth_policy != AuthPolicy::None
            && self.active_profile_id != DEFAULT_PROFILE_ID
        {
            self.active_profile_id = DEFAULT_PROFILE_ID.to_string();
            true
        } else {
            false
        }
    }
}

/// Derives a 32-byte E2E sync key from a profile passphrase/PIN + 16-byte per-profile salt using Argon2id.
pub fn derive_e2e_key(secret: &str, salt: &[u8; 16]) -> Result<[u8; 32], ProfileError> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|e| ProfileError::Hash(e.to_string()))?;
    Ok(key)
}

/// Encrypts a sync payload (e.g., Gzip JSON ops/snapshot) using XChaCha20-Poly1305 with a fresh random
/// 24-byte nonce. Wire envelope: `b"MSE1" || nonce(24) || ciphertext+tag`.
pub fn encrypt_sync_payload(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, ProfileError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| ProfileError::EncryptFailed)?;

    let mut out = Vec::with_capacity(E2E_ENVELOPE_MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(E2E_ENVELOPE_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_sync_payload(key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>, ProfileError> {
    if envelope.len() < E2E_ENVELOPE_MAGIC.len() + NONCE_LEN + 16
        || &envelope[..E2E_ENVELOPE_MAGIC.len()] != E2E_ENVELOPE_MAGIC
    {
        return Err(ProfileError::DecryptFailed);
    }
    let nonce_start = E2E_ENVELOPE_MAGIC.len();
    let ct_start = nonce_start + NONCE_LEN;
    let nonce = XNonce::from_slice(&envelope[nonce_start..ct_start]);
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(nonce, &envelope[ct_start..])
        .map_err(|_| ProfileError::DecryptFailed)
}

const MSE2_MAGIC: &[u8; 4] = b"MSE2";
const MSE2_SALT_LEN: usize = 16;
const MSE2_NONCE_LEN: usize = 12;
const MSE2_PBKDF2_ITERS: u32 = 120_000;

pub fn wipe_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to stack-owned key bytes.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Encrypts a sync payload using cross-platform `MSE2` envelope (`PBKDF2-HMAC-SHA256` 120k +
/// `AES-256-GCM`), 100% wire-compatible with Android `mihon-sync` (`javax.crypto`).
/// Layout: `b"MSE2" || salt(16) || nonce(12) || ciphertext+gcmTag(16)`.
pub fn encrypt_sync_payload_mse2(secret: &str, plaintext: &[u8]) -> Result<Vec<u8>, ProfileError> {
    use aes_gcm::aead::{Aead as GcmAead, KeyInit as GcmKeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    if secret.is_empty() {
        return Err(ProfileError::EncryptFailed);
    }

    let mut salt = [0u8; MSE2_SALT_LEN];
    let mut nonce_bytes = [0u8; MSE2_NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(secret.as_bytes(), &salt, MSE2_PBKDF2_ITERS, &mut key);

    let cipher = Aes256Gcm::new((&key).into());
    wipe_bytes(&mut key);

    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|_| ProfileError::EncryptFailed)?;

    let mut out =
        Vec::with_capacity(MSE2_MAGIC.len() + MSE2_SALT_LEN + MSE2_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MSE2_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts an `MSE2` envelope produced by Android `mihon-sync` or `encrypt_sync_payload_mse2`.
pub fn decrypt_sync_payload_mse2(secret: &str, envelope: &[u8]) -> Result<Vec<u8>, ProfileError> {
    use aes_gcm::aead::{Aead as GcmAead, KeyInit as GcmKeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};

    if secret.is_empty() {
        return Err(ProfileError::DecryptFailed);
    }

    let header_len = MSE2_MAGIC.len() + MSE2_SALT_LEN + MSE2_NONCE_LEN;
    if envelope.len() < header_len + 16 || &envelope[..MSE2_MAGIC.len()] != MSE2_MAGIC {
        return Err(ProfileError::DecryptFailed);
    }
    let salt = &envelope[MSE2_MAGIC.len()..MSE2_MAGIC.len() + MSE2_SALT_LEN];
    let nonce_start = MSE2_MAGIC.len() + MSE2_SALT_LEN;
    let nonce = Nonce::from_slice(&envelope[nonce_start..header_len]);
    let ciphertext = &envelope[header_len..];

    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<sha2::Sha256>(secret.as_bytes(), salt, MSE2_PBKDF2_ITERS, &mut key);

    let cipher = Aes256Gcm::new((&key).into());
    wipe_bytes(&mut key);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| ProfileError::DecryptFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_unlimited_profiles_stealth_pin_routing_and_auto_lock() {
        let mut reg = ProfileRegistry::default();
        assert_eq!(reg.active_profile().sync_devices_prefix(), "devices");

        let mut work_profile = ProfileConfig::new_custom("Study / Raw JP");
        work_profile.set_pin("1122").unwrap();
        let work_id = reg.add_profile(work_profile);

        let mut private_nsfw = ProfileConfig::new_custom("Private Vault");
        private_nsfw.is_hidden = true;
        private_nsfw.nsfw_policy = NsfwPolicy::Allow;
        private_nsfw.flag_secure = true;
        private_nsfw.e2e_encrypted_sync = true;
        private_nsfw.set_pin("994488").unwrap();
        let nsfw_id = reg.add_profile(private_nsfw);

        // Hidden profile is excluded from visible switcher list
        assert_eq!(reg.visible_profiles().len(), 2);
        assert_eq!(reg.profiles.len(), 3);

        // Stealth PIN routing jumps directly into the matching hidden profile
        let unlocked = reg.unlock_by_pin("994488").unwrap();
        assert_eq!(unlocked.profile_id, nsfw_id);
        assert_eq!(unlocked.nsfw_policy, NsfwPolicy::Allow);
        assert_eq!(
            unlocked.sync_devices_prefix(),
            format!("profiles/{nsfw_id}/devices")
        );

        // Wrong PIN fails cleanly without changing active profile
        assert!(reg.unlock_by_pin("0000").is_none());

        // Auto-lock returns safely to default profile
        assert!(reg.auto_lock_to_default());
        assert_eq!(reg.active_profile_id, DEFAULT_PROFILE_ID);

        // Can still unlock second custom profile via its own PIN
        assert_eq!(reg.unlock_by_pin("1122").unwrap().profile_id, work_id);
        assert!(reg.remove_profile(DEFAULT_PROFILE_ID).is_err());
    }

    #[test]
    fn e2e_xchacha20_poly1305_encrypt_decrypt_round_trip_and_tamper_rejection() {
        let salt = [7u8; 16];
        let key = derive_e2e_key("my-vault-passphrase", &salt).unwrap();
        let wrong_key = derive_e2e_key("wrong-passphrase", &salt).unwrap();

        let payload = br#"[{"opId":"op-secret","type":"CHAPTER_PROGRESS"}]"#;
        let encrypted = encrypt_sync_payload(&key, payload).unwrap();
        assert_ne!(&encrypted, payload);

        let decrypted = decrypt_sync_payload(&key, &encrypted).unwrap();
        assert_eq!(decrypted, payload);

        assert!(decrypt_sync_payload(&wrong_key, &encrypted).is_err());

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_sync_payload(&key, &tampered).is_err());
    }

    #[test]
    fn e2e_mse2_aes_gcm_round_trip_and_tamper_rejection() {
        let payload = br#"[{"opId":"op-android","type":"MANGA_FAVORITE"}]"#;
        let encrypted = encrypt_sync_payload_mse2("android-shared-secret", payload).unwrap();
        assert_eq!(&encrypted[..4], b"MSE2");

        let decrypted = decrypt_sync_payload_mse2("android-shared-secret", &encrypted).unwrap();
        assert_eq!(decrypted, payload);

        assert!(decrypt_sync_payload_mse2("wrong-secret", &encrypted).is_err());

        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_sync_payload_mse2("android-shared-secret", &tampered).is_err());
    }
}
