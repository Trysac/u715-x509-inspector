use proptest::prelude::*;
use x509_inspector::load;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..1024)) {
        // load should never panic
        let _ = load(&data);
    }
}
