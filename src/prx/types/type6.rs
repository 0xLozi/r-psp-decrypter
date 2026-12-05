use crate::{error_handling::errors::KirkError};
use sha1::{Sha1, Digest};
use crate::kirk_lib::kirk_engine::{kirk7};
use std::ops::Range;

const MIN_LEN: usize = 0x150;
const TAG: Range<usize> = 0x00..0x04;
const EMPTY: Range<usize> = 0x04..0x3C;
const ECDSASIGNATURETRAIL: Range<usize> = 0x3C..0x5C;
const ID: Range<usize> = 0x5C..0x6C;
const SHA1: Range<usize> = 0x6C..0x80;
const KIRKHEADER1: Range<usize> = 0x80..0xB0;
const KIRKHEADER2: Range<usize> = 0xB0..0xC0;
const KIRKHEADER: Range<usize> = 0x80..0xC0;
const KIRKMETADATA: Range<usize> = 0xC0..0xD0;
const PRXHEADER: Range<usize> = 0xD0..0x150;

pub struct PrxType6 {
    data: [u8;0x150],
}

impl PrxType6 {
    pub fn new(inbuff: &[u8]) -> Result<Self, KirkError> {
        if inbuff.len() < MIN_LEN {
            return Err(KirkError::InvalidSize)
        }
        let mut data = [0u8;MIN_LEN];
        if inbuff.len() >= MIN_LEN {
            data[TAG].copy_from_slice(&inbuff[0xD0..0xD0+4]);
            data[ECDSASIGNATURETRAIL].copy_from_slice(&inbuff[0x10C..0x10C+0x20]);
            data[ID].copy_from_slice(&inbuff[0x140..0x140+0x10]);
            data[SHA1].copy_from_slice(&inbuff[0x12C..0x12C+0x14]);
            data[KIRKHEADER1].copy_from_slice(&inbuff[0x80..0x80 + (0x40-0x10)]);
            data[KIRKHEADER2].copy_from_slice(&inbuff[0xC0..0xC0+0x10]);
            data[KIRKMETADATA].copy_from_slice(&inbuff[0xB0..0xB0+0x10]);
            data[PRXHEADER].copy_from_slice(&inbuff[..0x80]);
        } else {
            return Err(KirkError::InvalidSize)
        }

        Ok(PrxType6 { data })
    }

    pub fn decrypt(&mut self, key_id: i32) -> Result<(), KirkError> {
        let start = ID.start;
        let decrypt_block = &mut self.data[start .. start + 0x60];

        kirk7(decrypt_block, key_id)?;

        Ok(())
    }

    pub fn tag(&self) -> &[u8] { &self.data[TAG] }
    pub fn id(&self) -> &[u8] { &self.data[ID] }
    pub fn sha1(&self) -> &[u8] { &self.data[SHA1] }
    pub fn kirk_header1(&self) -> &[u8] { &self.data[KIRKHEADER1] }
    pub fn kirk_header2(&self) -> &[u8] { &self.data[KIRKHEADER2] }
    pub fn kirk_header(&self) -> &[u8] { &self.data[KIRKHEADER] }
    pub fn prx_header(&self) -> &[u8] { &self.data[PRXHEADER] }
    pub fn empty(&self) -> &[u8] { &self.data[EMPTY] }
    pub fn kirk_metadata(&self) -> &[u8] { &self.data[KIRKMETADATA] }
    pub fn ecdsa_signature_trail(&self) -> &[u8] { &self.data[ECDSASIGNATURETRAIL] }

	//SHA_CTX ctx;
	//SHAInit(&ctx);
	//SHAUpdate(&ctx, type6.tag, sizeof(type6.tag));
	//SHAUpdate(&ctx, xorbuf.data(), 0x10);
	//SHAUpdate(&ctx, type6.empty, sizeof(type6.empty));
	//SHAUpdate(&ctx, type6.ecdsaSignatureTail, sizeof(type6.ecdsaSignatureTail));
	//SHAUpdate(&ctx, type6.id, sizeof(type6.id));
	//SHAUpdate(&ctx, type6.kirkHeader, sizeof(type6.kirkHeader));
	//SHAUpdate(&ctx, type6.kirkMetadata, sizeof(type6.kirkMetadata));
	//SHAUpdate(&ctx, type6.prxHeader, sizeof(type6.prxHeader));
    //u8 sha1[0x14];
	//SHAFinal(sha1, &ctx);

    pub fn is_valid(&self, xorbuf: &[u8;0x90]) -> Result<bool, KirkError> {
        let mut hasher = Sha1::new();
        hasher.update(self.tag());

        // The range end is exclusive, so xorbuf[0x10] is not included.
        // C equivalent: SHAUpdate(&ctx, xorbuf.data(), 0x10);
        //
        // xorbuf is a fixed [u8; 0x90], so this slice is always in bounds and cannot panic.
        // No try_into() is needed because update() takes impl AsRef<[u8]>.
        // update: I convert xorbuf parameter as a fixed size, just in case it never panics
        hasher.update(&xorbuf[..0x10]);
        hasher.update(self.empty());
        hasher.update(self.ecdsa_signature_trail());
        hasher.update(self.id());
        hasher.update(self.kirk_header());
        hasher.update(self.kirk_metadata());
        hasher.update(self.prx_header());

        let hash_calculated = hasher.finalize();
        Ok(hash_calculated[..] == self.sha1()[..])
    }
}



