use r_psp_decrypter::prx::decrypt_prx;

#[test]
fn prx_short_header_returns_err() {
    let mut buff = include_bytes!("regression/crash-4a4afc1488c5a7c7d3b683ff3c1881aa195f5371").to_vec();
    let res = decrypt_prx(&mut buff, &mut None, &mut None);
    assert!(res.is_err());
}
