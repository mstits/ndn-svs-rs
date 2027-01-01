//! Single-writer crash recovery. The supervisor provides a per-peer recovery
//! secret over stdin. Only public Data, commit timestamps and the MAC are stored.
use super::{Result, now};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
use svs_v3_lab::MAX_BYTES;
use zeroize::Zeroizing;

type Tag = Hmac<Sha256>;
pub struct Journal {
    directory: File,
    file: File,
    tip: std::path::PathBuf,
    offset: u64,
    mac: Tag,
    signing: Zeroizing<[u8; 32]>,
}

impl Journal {
    pub fn open(path: &Path, secret: &[u8; 32], binding: &[u8]) -> Result<Self> {
        if !path.exists() {
            fs::DirBuilder::new().mode(0o700).create(path)?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            File::open(parent)?.sync_all()?;
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err("state must be a private directory".into());
        }
        let directory = File::open(path)?;
        directory
            .try_lock()
            .map_err(|_| "peer state is already in use")?;
        let hk = Hkdf::<Sha256>::new(Some(binding), secret);
        let mut signing = Zeroizing::new([0; 32]);
        let mut auth = Zeroizing::new([0; 32]);
        hk.expand(b"ndn-peer-v1/signing", signing.as_mut())
            .map_err(|_| "key derivation failed")?;
        hk.expand(b"ndn-peer-v1/journal", auth.as_mut())
            .map_err(|_| "key derivation failed")?;
        let mac = Tag::new_from_slice(auth.as_ref())?;
        let tip = path.join("tip");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path.join("events"))?;
        let journal = Self {
            directory,
            file,
            tip,
            offset: 0,
            mac,
            signing,
        };
        if !journal.tip.try_exists()? {
            if journal.file.metadata()?.len() != 0 {
                return Err("missing journal checkpoint".into());
            }
            journal.checkpoint()?;
        }
        Ok(journal)
    }

    pub fn seed(&self, id: u64) -> Result<Zeroizing<[u8; 32]>> {
        let mut seed = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::from_prk(self.signing.as_ref())
            .map_err(|_| "invalid recovery key")?
            .expand(&id.to_be_bytes(), seed.as_mut())
            .map_err(|_| "seed derivation failed")?;
        Ok(seed)
    }

    fn checkpoint(&self) -> Result<()> {
        let tmp = self.tip.with_extension("next");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&self.offset.to_be_bytes())?;
        f.write_all(&self.mac.clone().finalize().into_bytes())?;
        f.sync_all()?;
        fs::rename(tmp, &self.tip)?;
        self.directory.sync_all()?;
        Ok(())
    }

    pub fn append(&mut self, wire: &[u8]) -> Result<()> {
        if wire.is_empty() || wire.len() > MAX_BYTES {
            return Err("invalid event size".into());
        }
        let time = now().to_be_bytes();
        let size = (wire.len() as u32).to_be_bytes();
        for bytes in [time.as_slice(), size.as_slice(), wire] {
            self.file.write_all(bytes)?;
            self.mac.update(bytes);
            self.offset += bytes.len() as u64;
        }
        self.file.sync_data()?;
        self.checkpoint()
    }

    pub fn replay(&mut self, mut apply: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<u64> {
        let header = fs::read(&self.tip)?;
        if header.len() != 40 {
            return Err("invalid checkpoint length".into());
        }
        let end = u64::from_be_bytes(header[..8].try_into()?);
        if end > self.file.metadata()?.len() {
            return Err("truncated journal".into());
        }
        // Verify the entire committed prefix before passing bytes to the peer.
        let mut buf = [0u8; 16384];
        let mut input = Read::by_ref(&mut self.file).take(end);
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            self.mac.update(&buf[..n]);
        }
        self.mac
            .clone()
            .verify_slice(&header[8..])
            .map_err(|_| "wrong state identity, secret or damaged log")?;
        self.file.set_len(end)?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut count = 0;
        while self.offset < end {
            let mut meta = [0; 12];
            self.file.read_exact(&mut meta)?;
            let at = u64::from_be_bytes(meta[..8].try_into()?);
            let size = u32::from_be_bytes(meta[8..].try_into()?) as usize;
            self.offset += 12 + size as u64;
            if !(1..=MAX_BYTES).contains(&size) || self.offset > end {
                return Err("invalid journal record".into());
            }
            self.file.read_exact(&mut buf[..size])?;
            apply(at, &buf[..size])?;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_discards_uncommitted_tail_and_rejects_wrong_key_or_corruption() {
        let dir =
            std::env::temp_dir().join(format!("ndn-journal-{}-{}", std::process::id(), now()));
        let open = |k| Journal::open(&dir, &[k; 32], b"run/role");
        let mut j = open(3).unwrap();
        assert!(open(3).is_err());
        j.replay(|_, _| Ok(())).unwrap();
        j.append(b"first").unwrap();
        j.file.write_all(b"torn tail").unwrap();
        let seed = j.seed(4).unwrap();
        drop(j);
        assert!(
            open(4)
                .unwrap()
                .replay(|_, _| panic!("unverified bytes"))
                .is_err()
        );
        let mut j = open(3).unwrap();
        assert_eq!(
            j.replay(|_, data| {
                assert_eq!(data, b"first");
                Ok(())
            })
            .unwrap(),
            1
        );
        assert_eq!(*seed, *j.seed(4).unwrap());
        assert_ne!(*seed, *j.seed(5).unwrap());
        assert_eq!(j.file.metadata().unwrap().len(), 17);
        j.file.seek(SeekFrom::Start(12)).unwrap();
        j.file.write_all(b"X").unwrap();
        drop(j);
        assert!(
            open(3)
                .unwrap()
                .replay(|_, _| panic!("corrupt record"))
                .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
