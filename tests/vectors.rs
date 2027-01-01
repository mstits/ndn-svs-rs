use svs_v3_lab::{MAX_BYTES, Vector};

fn decode(s: &str) -> Vector {
    Vector::decode(&hex::decode(s).unwrap(), 100).unwrap()
}

#[test]
fn restart_and_stale_progress() {
    let ours = decode("c90fca0d0703080161d206d40102d60105");
    let peer = decode("c917ca150703080161d206d40102d60103d206d40109d60102");
    let (both, gaps) = ours.reconcile(&peer).unwrap();
    assert_eq!(
        both,
        decode("c917ca150703080161d206d40102d60105d206d40109d60102")
    );
    assert_eq!(gaps.len(), 1);
    assert_eq!((gaps[0].boot, gaps[0].first, gaps[0].last), (9, 1, 2));
    assert_eq!(both, peer.reconcile(&ours).unwrap().0);
    assert!(both.reconcile(&peer).unwrap().1.is_empty());
}

#[test]
fn component_order_ignores_total_name_length_and_preserves_empty_nodes() {
    // /a/b sorts before /zz even though the encoded name is longer.
    let v = decode("c919ca06070408027a7aca050703320100ca080706080161080162");
    assert_eq!(
        hex::encode(v.encode().unwrap()),
        "c919ca080706080161080162ca06070408027a7aca050703320100"
    );
}

#[test]
fn duplicate_pairs_normalize_to_maximum() {
    let v = decode("c917ca150703080161d206d40102d60108d206d40102d60103");
    assert_eq!(v, decode("c90fca0d0703080161d206d40102d60108"));
}

#[test]
fn detects_truncation_and_invalid_fields() {
    let good = hex::decode("c90fca0d0703080161d206d40102d60105").unwrap();
    for i in 0..good.len() {
        assert!(Vector::decode(&good[..i], 100).is_err());
    }
    for s in [
        "c90000",
        "fd00c900",
        "c902cc00",
        "c907ca050703080261",
        "c90fca0d0703080161d206d40102d60100",
        "c90fca0d0703080161d206d60102d40103",
        "c90fca0d0703010161d206d40102d60103",
        "c90aca080703080161cc0101",
        "c911ca0f0703080161d208d403000002d60103",
    ] {
        assert!(
            Vector::decode(&hex::decode(s).unwrap(), 100).is_err(),
            "{s}"
        );
    }
    assert!(Vector::decode(&vec![0; MAX_BYTES + 1], 0).is_err());
}

#[test]
fn rejects_whole_vector_if_an_epoch_is_over_a_day_ahead() {
    let wire = hex::decode("c91aca180703080161d206d40102d60108d209d40400015181d60103").unwrap();
    assert!(Vector::decode(&wire, 1).is_ok());
    assert!(Vector::decode(&wire, 0).is_err());
}

#[test]
fn valid_integer_widths_and_maximum_sequence_do_not_expand_work() {
    let v = decode("c917ca150703080161d20ed4020002d608ffffffffffffffff");
    let (merged, gaps) = Vector::default().reconcile(&v).unwrap();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].last, u64::MAX);
    assert_eq!(
        hex::encode(merged.encode().unwrap()),
        "c916ca140703080161d20dd40102d608ffffffffffffffff"
    );
    assert!(merged.reconcile(&v).unwrap().1.is_empty());
}

#[test]
fn long_tlvs_and_oversized_merges() {
    use ndn_tlv::TlvWriter;
    let make = |value| {
        let mut w = TlvWriter::new();
        w.write_nested(201, |v| {
            v.write_nested(202, |e| {
                e.write_nested(7, |n| n.write_tlv(8, &vec![value; 5000]))
            })
        });
        let wire = w.finish();
        let v = Vector::decode(&wire, 0).unwrap();
        assert_eq!(v.encode().unwrap(), wire);
        v
    };
    assert!(make(1).reconcile(&make(2)).is_err());
}

#[test]
fn duplicate_node_entries_recover_one_sequence_above_u32() {
    let local = decode("c91aca180703080161d209d40102d604ffffffffd206d40103d60101");
    let high = "ca140703080161d20dd40102d6080000000100000000";
    let low = "ca150703080161d206d40102d60107d206d40103d60101";
    for (a, b) in [(high, low), (low, high)] {
        let remote = decode(&format!("c92d{a}{b}"));
        let (merged, gaps) = local.reconcile(&remote).unwrap();
        assert_eq!(
            hex::encode(merged.encode().unwrap()),
            "c91eca1c0703080161d20dd40102d6080000000100000000d206d40103d60101"
        );
        assert_eq!(gaps.len(), 1);
        assert_eq!(
            (gaps[0].boot, gaps[0].first, gaps[0].last),
            (2, 1_u64 << 32, 1_u64 << 32)
        );
    }
}
