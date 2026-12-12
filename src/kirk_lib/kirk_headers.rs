use crate::error_handling::errors::KirkError;
use aes::Aes128;


pub struct KirkCmd1Header {
    pub data: [u8; 0x90],
}

impl KirkCmd1Header {

    // Recibe el kirk_block de 144 recientemente desencriptado
    pub fn new(decrypted_kirk_block: &[u8]) -> Self {
        let mut data = [0u8; 0x90];

        // Copiamos los 144 bytes desencriptados a nuestra estructura
        data.copy_from_slice(&decrypted_kirk_block[0..0x90]);
        Self { data }
    }

    pub fn aes_key(&self) -> &[u8] {
        &self.data[0x00..0x10]
    }

    pub fn cmac_key(&self) -> &[u8] {
        &self.data[0x10..0x20]
    }

    // The all-important header hash for CMD10! (Offset 0x20 to 0x30)
    pub fn cmac_header_hash(&self) -> &[u8] {
        &self.data[0x20..0x30]
    }

    // The data hash for the final CMD10 check (Offset 0x30 to 0x40)
    pub fn cmac_data_hash(&self) -> &[u8] {
        &self.data[0x30..0x40]
    }

    // The 32 bytes of unused padding (Offset 0x40 to 0x60)
    pub fn unused(&self) -> &[u8] {
        &self.data[0x40..0x60]
    }

    pub fn mode(&self) -> Result<u32,KirkError> {
        return Ok(
            u32::from_le_bytes(self.data[0x60..0x64]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
            )
        );
    }

    // If you ever need the raw u8 of ecdsa_hash instead of the boolean
    pub fn ecdsa_hash_raw(&self) -> u8 {
        self.data[0x64]
    }

    pub fn is_ecdsa(&self) -> bool {
        self.data[0x64] == 1
    }

    pub fn data_size(&self) -> Result<u32, KirkError> {
    return Ok (
            u32::from_le_bytes(
                self.data[0x70..0x74]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
            )
        );
    }

    pub fn data_offset(&self) -> Result<u32, KirkError> {
        return Ok(
            u32::from_le_bytes(self.data[0x74..0x78]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
            )
        );
    }

    // Unknown padding 3 (11 bytes, from 0x65 to 0x70)
    pub fn unk3(&self) -> &[u8] {
        &self.data[0x65..0x70]
    }

    // Unknown padding 4 (8 bytes, from 0x78 to 0x80)
    pub fn unk4(&self) -> &[u8] {
        &self.data[0x78..0x80]
    }

    // Unknown padding 5 (16 bytes, finishing out the 0x90 buffer!)
    pub fn unk5(&self) -> &[u8] {
        &self.data[0x80..0x90]
    }

}


#[allow(dead_code, non_camel_case_types)]
pub struct Kirk_SHA1_HEADER {
    pub data_size: u32
}
impl Kirk_SHA1_HEADER {
    pub fn new(inbuff: &[u8]) -> Result<Self, KirkError> {
        let data_size = u32::from_le_bytes(inbuff[..4].try_into()?);

        Ok(
            Self {
                data_size
            }
        )
    }
}

// I have to delete this.. Since we aren't performing Firmware Updates decryption 
//#[allow(dead_code, non_camel_case_types)]
//pub struct ECDSA_POINT <'steve> {
    //x: &'steve mut [u8;0x14],
    //y: &'steve mut [u8;0x14],
//} // 0x28
//
//impl <'steve> ECDSA_POINT <'steve> {
    //pub fn new(outbuff: &'steve mut [u8]) -> Self {
//
        //let (x_slice, rest_buffer) = outbuff.split_at_mut(0x14);
        //let (y_slice, _) = rest_buffer.split_at_mut(0x14);
//
        //Self {
            //x: x_slice.try_into().unwrap(),
            //y: y_slice.try_into().unwrap()
        //}
    //}
//}

// This is from decrypting firmware updates. Therefore instead of just doing overengineering adding
// a new made custom error and then raise it before changing the return value by wrapping thme into
// Result. I just comment them since they are deprecated lmao
//#[allow(dead_code, non_camel_case_types)]
//pub struct Kirk_CMD12_BUFFER <'axel>{
   // private_key: &'axel mut [u8;0x14],
   // public_key: ECDSA_POINT<'axel>,
//}
//
//impl <'axel> Kirk_CMD12_BUFFER <'axel> {
   // 
   // pub fn new(outbuff: &'axel mut [u8]) -> Self {
       // let (private_key, rest_buffer) = outbuff.split_at_mut(0x14);
       // let public_key = ECDSA_POINT::new(&mut rest_buffer[..0x28]);
//
       // Self {
           // private_key: private_key.try_into().unwrap(),
           // public_key
       // }
   // }
//}



// KIRK_CMD1_ECDSA_HEADER* eheader = (KIRK_CMD1_ECDSA_HEADER*) inbuff;
pub struct KirkCmd1EcdsaHeader {
    // something like this, but first let's measure the total size of the buffer combined
    pub data: [u8; 0x90]
}

impl KirkCmd1EcdsaHeader {

    pub fn new(inbuff: &[u8]) -> Self {
        let mut data = [0u8;0x90];
        data.copy_from_slice(inbuff);
        Self { data }
    } 

    pub fn aes_key(&self) -> &[u8] {
        &self.data[0..0x10]
    }

    pub fn header_sig_r(&self) -> &[u8] {
        &self.data[0x10..0x24]
    }

    pub fn header_sig_s(&self) -> &[u8] {
        &self.data[0x24..0x38]
    }

    pub fn data_sig_r(&self) -> &[u8] {
        &self.data[0x38..0x4C]
    }

    pub fn data_sig_s(&self) -> &[u8] {
        &self.data[0x4C..0x60]
    }

    pub fn mode(&self) -> Result<u32,KirkError> {
        return Ok(
            u32::from_le_bytes(self.data[0x60..0x64]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
            )
        );
    }
    
    pub fn ecdsa_hash(&self) -> u8 {
        self.data[0x64]
    }

    // unk3 is an array of 11 bytes, so it goes from 0x65 to 0x70
    pub fn unk3(&self) -> &[u8] {
        &self.data[0x65..0x70]
    }

    pub fn data_size(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(
            self.data[0x70..0x74]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
        ))
    }

    pub fn data_offset(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(
            self.data[0x74..0x78]
                .try_into()
                .map_err(|_| KirkError::ConversionFailed)?
        ))
    }

    pub fn unk4(&self) -> &[u8] {
        &self.data[0x78..0x80]
    }

    // unk5 is the final 16 bytes, which leads to push us exactly to the 0x90 limit!!!!!!!!!!!!!!!!!!1
    pub fn unk5(&self) -> &[u8] {
        &self.data[0x80..0x90]
    }
}


#[allow(dead_code, non_camel_case_types)]
pub struct Kirk_Aes128CBC_Header {
    data: [u8;0x14],
}
impl Kirk_Aes128CBC_Header {
    pub fn new(inbuff: &[u8]) -> Self {
        let mut data = [0u8;0x14];
        data.copy_from_slice(&inbuff[..0x14]);

        Self {
            data
        }
    }

    pub fn mode(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(self.data[0..4].try_into()?))
    }

    pub fn unk_4(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(self.data[4..8].try_into()?))
    }

    pub fn unk_8(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(self.data[8..0xC].try_into()?))
    }

    pub fn keyseed(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(self.data[0xC..0x10].try_into()?))
    }

    pub fn data_size(&self) -> Result<u32, KirkError> {
        Ok(u32::from_le_bytes(self.data[0x10..0x14].try_into()?))
    }

}



// inside the original tool it says this: small struct for temporary keeping AES & CMAC key from CMD1 header
pub struct HeaderKeys {
    pub aes: [u8;16],
    pub cmac: [u8;16],
}

// this one I think I can use KirkError or something like that because i have thiserror that
// automatically casts that error and put it into kirkerror or smt like that
impl HeaderKeys {
    pub fn new(slice: &[u8;32]) -> Result<Self, KirkError> {
        let aes = slice[0..16].try_into()?;
        let cmac = slice[16..32].try_into()?;

        Ok(
            Self {
                aes,
                cmac
            }
        )
    }
}

pub struct KirkCtx { 
    pub is_kirk_initialized: u8,
    pub aes_kirk1: Aes128,
}

pub struct kirk_cmd1_header<'a> {
    pub data: &'a mut [u8; 0x90]
}

impl <'a> kirk_cmd1_header <'a> {

    pub fn new(slice: &'a mut [u8]) -> Result<Self, KirkError> {
        if slice.len() < 0x90 {
            return Err(KirkError::SizeError)
        }
        let data: &'a mut [u8; 0x90] = (&mut slice[..0x90])
            .try_into()
            .unwrap(); // I can explain: Above I'm making sure that the len is valid. Therefore is
                       // literally impossible that this fails. Also, there's a small explanation
                       // inside decision_designs.md that explains deeply this code

        Ok(Self { data: data })
    }

    pub fn aes_key() -> std::ops::Range<usize> {
        0..0x10
    }

    pub fn header_sig_r() -> std::ops::Range<usize> {
        0x10..0x24
    }

    pub fn header_sig_s() -> std::ops::Range<usize> {
        0x24..0x38
    }

    pub fn data_sig_r() -> std::ops::Range<usize> {
        0x38..0x4C
    }

    pub fn data_sig_s() -> std::ops::Range<usize> {
        0x4C..0x60
    }

    pub fn mode(&self) -> Result<u32,KirkError> {
        Ok(read_u32_le(self.data, 0x60)?)
    }

    pub fn mode_r() -> usize {
        0x60
    }
    
    pub fn ecdsa_hash(&self) -> u8 {
        self.data[0x64]
    }

    pub fn ecdsa_hash_r() -> usize {
        0x64
    }

    // unk3 is an array of 11 bytes, so it goes from 0x65 to 0x70
    pub fn unk3() -> std::ops::Range<usize> {
        0x65..0x70
    }

    pub fn data_size(&self) -> Result<u32, KirkError> {
        Ok(read_u32_le(self.data, 0x70)?)
    }

    pub fn data_size_r() -> std::ops::Range<usize> {
        0x70..0x70+4
    }

    pub fn data_offset(&self) -> Result<u32, KirkError> {
        Ok(read_u32_le(self.data, 0x74)?)
    }

    pub fn unk4() -> std::ops::Range<usize> {
        0x78..0x80
    }

    // unk5 is the final 16 bytes, which leads to push us exactly to the 0x90 limit!!!!!!!!!!!!!!!!!!1
    pub fn unk5() -> std::ops::Range<usize> {
        0x80..0x90
    }
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, KirkError> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4).ok_or(KirkError::SizeError)?.try_into()?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Result<i32, KirkError> {
    Ok (i32::from_le_bytes ( buf.get(offset..offset+4).ok_or(KirkError::SizeError)?.try_into()?))
}
