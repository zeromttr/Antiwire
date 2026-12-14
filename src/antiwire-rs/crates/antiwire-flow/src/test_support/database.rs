use antiwire_secrets::UnixSecureFileKeyProvider;
use antiwire_store::Store;
use std::sync::Arc;

pub fn open_store(dir: &std::path::Path) -> Arc<Store> {
    let keys = UnixSecureFileKeyProvider::new(dir.join("key"));
    Arc::new(Store::open_with_keystore(dir.join("db.sqlite"), &keys).expect("open"))
}

pub fn fixture() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = open_store(dir.path());
    (dir, store)
}
