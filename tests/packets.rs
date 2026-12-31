use svs_v3_lab::{MAX_BYTES, packet::*};

#[test]
fn name_rules_and_publication_numbering() {
    let node = generic_name("/lab/a").unwrap();
    let group = generic_name("/lab/group").unwrap();
    let name = publication_name(&node, &group, 1700000000, 4).unwrap();
    // Produced independently by python-ndn's SVS v3 publication_name.
    assert_eq!(
        hex::encode(name),
        "071d08036c616208016108036c6162080567726f757038046553f1003a0104"
    );
    assert!(publication_name(&node, &group, 1, 0).is_err());
    for invalid in ["/", "/a/", "a", "/a//b", "/a/..", "/%07", "/50=123"] {
        assert!(generic_name(invalid).is_err());
    }
    assert!(interest(&[7, 2, 8, 2], 200).is_err());
    assert!(interest(&node, 0).is_err());
}

#[test]
fn packet_verification_requires_exact_binary_names_and_pin() {
    let n = generic_name("/a").unwrap();
    let k = generic_name("/a/KEY/run").unwrap();
    let v = public_key(&[9; 32]).unwrap();
    let packet = sign_data(&n, &k, b"evidence", &[9; 32], 1000).unwrap();
    assert_eq!(verify_data(&packet, &n, &k, &v).unwrap(), &b"evidence"[..]);
    for (name, key, pin) in [
        (&k, &k, v),
        (&n, &n, v),
        (&n, &k, public_key(&[7; 32]).unwrap()),
    ] {
        assert!(verify_data(&packet, name, key, &pin).is_err());
    }
    for i in 0..packet.len() {
        assert!(verify_data(&packet[..i], &n, &k, &v).is_err());
    }
    let mut extra = packet.to_vec();
    extra.push(0);
    assert!(verify_data(&extra, &n, &k, &v).is_err());
    for idx in [
        packet.windows(8).position(|p| p == b"evidence").unwrap(),
        packet.len() - 1,
    ] {
        let mut altered = packet.to_vec();
        altered[idx] ^= 1;
        assert!(verify_data(&altered, &n, &k, &v).is_err());
    }
}

#[test]
fn bounds_apply_to_entire_encoded_packet() {
    let n = generic_name("/a").unwrap();
    assert!(sign_data(&n, &n, &[0; MAX_BYTES], &[0; 32], 10).is_err());
    assert!(sign_data(&n, &n, b"", &[0; 31], 10).is_err());
    assert!(verify_data(&[0; MAX_BYTES + 1], &n, &n, &[0; 32]).is_err());
    assert!(public_key(&[0; 33]).is_err());
}

#[test]
fn repository_rejects_prefix_and_parameter_interests() {
    let name = generic_name("/a").unwrap();
    assert_eq!(
        exact_interest_name(&interest(&name, 4000).unwrap()),
        Some(name)
    );
    for wire in [
        "050707030801612100",
        "050707030801612400",
        "050707030801610a00",
        "05020700",
    ] {
        assert_eq!(exact_interest_name(&hex::decode(wire).unwrap()), None);
    }
}

#[test]
fn segmentation_requires_a_consistent_signed_final_block() {
    let root = generic_name("/measurements").unwrap();
    let key = generic_name("/producer/KEY/run").unwrap();
    let pin = public_key(&[5; 32]).unwrap();
    let data = sign_segment(&root, &key, b"second", &[5; 32], 1, 2).unwrap();
    assert_eq!(
        verify_segment(&data, &root, &key, &pin, 1, 2).unwrap(),
        &b"second"[..]
    );
    assert!(verify_segment(&data, &root, &key, &pin, 1, 3).is_err());
    assert!(verify_segment(&data, &root, &key, &pin, 0, 2).is_err());
    assert!(verify_segment(&data, &root, &key, &pin, 1, 0).is_err());
    let other = sign_data(
        &segment_name(&root, 1).unwrap(),
        &key,
        b"second",
        &[5; 32],
        1000,
    )
    .unwrap();
    assert!(verify_segment(&other, &root, &key, &pin, 1, 2).is_err());
}
