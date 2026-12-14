#![no_main]
use r_psp_decrypter::prx::decrypt_prx;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut inbuf = data.to_vec();
    let mut out_vec = vec![0u8; data.len()];
    let mut outbuf: Option<&mut [u8]> = Some(&mut out_vec);
    let _ = decrypt_prx(&mut inbuf, &mut outbuf);
});
