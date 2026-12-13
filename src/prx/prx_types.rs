use crate::error_handling::errors::{KirkError, PspError};
use crate::kirk_lib::kirk_engine::{kirk7, kirk_cmd1_decrypt};
use crate::kirk_lib::kirk_headers::{KirkCmd1Header, kirk_cmd1_header};
use crate::keys::{get_tag_info, get_tag_info_2};
use crate::prx::types::PrxType6;
use crate::tag_info::{KeyType};
use super::types;

fn psp_decrypt_type0(inbuf: &mut [u8], outbuf: &mut Option<&mut [u8]>) -> Result<usize, PspError> {
    // PspError has a #[from] variant for TryFromSliceError,
    // so `?` converts the error automatically.
    let decrypt_size = read_u32_le(inbuf, 0xB0)?;
    println!("Size to decrypt: {} bytes", decrypt_size);
    let tag = read_u32_le(inbuf, 0xD0)?;

    let key_info = get_tag_info(tag)?;
    let key_id = key_info.code as u32;
    let mut xorbuf = [0u8; 0x90];


    // Now we gotta copy the key the safest way
    match key_info.key { 
        KeyType::U8(k) => { 
            xorbuf.copy_from_slice(k); 
        } 
        KeyType::U32(k1) => { 
            for (i, &word) in k1.iter().enumerate() { 
                let start = i*4; 
                xorbuf[start..start+4].copy_from_slice(&word.to_le_bytes()); 
            } 
        }
    }

    let mut type0 = types::PrxType0::new(inbuf)?;

    if !type0.is_valid(&xorbuf) {
        return Err(PspError::ValidationFailed);
    }

    // With this we get the unencrypted kirk header
    type0.decrypt_header(&xorbuf, key_id as i32)?;

    let kirk_cmd = KirkCmd1Header::new(type0.kirk_block());

    if kirk_cmd.mode()? != 1 {
        return Err(PspError::InvalidMode)
    }

    let size = kirk_cmd.data_size()? as usize;
    let psp_header_size = 0x150;

    // Here I'm making sure that the buffer is big enough to hold both the header and the claimed payload
    if inbuf.len() < psp_header_size + size {
        return Err(PspError::CorruptedFile);
    }

    let payload = &mut inbuf[psp_header_size..psp_header_size+size];

    kirk_cmd1_decrypt(kirk_cmd.aes_key(), kirk_cmd.cmac_key(), payload)?;

    if let Some(out) = outbuf {
        if out.len() < size {
            return Err(PspError::SizeError);
        }

        out[..size].copy_from_slice(payload);
    }

    Ok(size)
}

fn psp_decrypt_type1(inbuf: &mut [u8], outbuf: &mut Option<&mut [u8]>) -> Result<usize, PspError> {
    let decrypt_size = read_u32_le(inbuf, 0xB0)?;
    println!("Size to decrypt: {} bytes", decrypt_size);
    let tag = read_u32_le(inbuf, 0xD0)?;


    // Now we obtain the tag_info from keys.rs
    let key_info = get_tag_info(tag)?;
    let key_id = key_info.code as i32;
    
    // We initialize each data with 0 
    let mut xorbuf = [0u8; 0x90];


    // Depending on the type-key, we need no make some additional steps in order to get the required key
    match key_info.key { 
        KeyType::U8(k) => { 
            xorbuf.copy_from_slice(k); 
        } 
        KeyType::U32(k1) => { 
            for (i, &word) in k1.iter().enumerate() { 
                let start = i*4; 
                xorbuf[start..start+4].copy_from_slice(&word.to_le_bytes()); 
            } 
        }
    }

    // Now we initialize the type1 struct
    let mut type1 = types::PrxType1::new(inbuf)?;

    // And then decrypt
	type1.decrypt(key_id)
    .map_err(|_| PspError::DecryptionFailed)?;

    // After decryption, we validate. If we do this step before the external decryption, it'll fail
    if !type1.is_valid(&xorbuf) {
        println!("The external decryption isn't valid (SHA-1 failed)");
        return Err(PspError::ValidationFailed);
    } 

    // We need to copy the slice in order to decrypt the header type 0
    let mut final_kirk_block = [0u8;0x90];

    // We copy the slice
	final_kirk_block.copy_from_slice(type1.kirk_block());

    // And we decrypt it
	decrypt_kirk_header_type_0(&mut final_kirk_block, type1.kirk_block(), &xorbuf, key_id)
	.map_err(|_| PspError::DecryptionFailed)?;


    // Then we create the KIRKCMDHEADER
	let kirk_cmd = KirkCmd1Header::new(&final_kirk_block);

    if kirk_cmd.mode().map_err(|_| PspError::ValidationFailed)? != 1 {
        return Err(PspError::InvalidMode)
    }

	// Something is weird... AES is a cipher by blocks, but &mut inbuf[0xD0..]
	// decrypt_size = 4.109.852 bytes..... 0xD0 .. 4.109.852 is 4.109.984
	// Difference = 132 bytes
	// could it be excsda signature?
	let real_size = decrypt_size as usize;
    let padded_size: usize;

    if real_size % 16 == 0 {
        padded_size = real_size;
    } else {
        padded_size = real_size + (16 - (real_size % 16 ));
    }

    // Next we copy the fake header that was at the first offset and we copy that into 0xD0, in order to paste the remaining steps for the decryption
    let mut fake_header = [0u8; 0x80];
    fake_header.copy_from_slice(type1.prx_header());
    inbuf[0xD0..0x150].copy_from_slice(&fake_header);

    // Sobreescribimos los primeros 80 bytes de la cabecera falsa
    // con el sobrante del bloque Kirk desencriptado.
    inbuf[0xD0..0x120].copy_from_slice(&final_kirk_block[0x20..0x70]);

    if inbuf.len() < 0xD0 + padded_size {
        return Err(PspError::CorruptedFile);
    }
    let payload = &mut inbuf[0xD0 .. 0xD0 + padded_size];

    kirk_cmd1_decrypt(kirk_cmd.aes_key(), kirk_cmd.cmac_key(), payload)
        .map_err(|_| PspError::DecryptionFailed)?;

    if let Some(out) = outbuf {
        if out.len() < real_size {
            return Err(PspError::SizeError);
        }

        out[..real_size].copy_from_slice(&payload[..real_size]);
    }

    Ok(real_size)
}


fn psp_decrypt_type2(inbuf: &mut [u8], outbuf: &mut Option<&mut [u8]>) -> Result<usize, PspError> {
    if inbuf.len() < 0x150 {
        return Err(PspError::CorruptedFile)
    }

    // First we have to search into get_tag_2
    // Tag offset is the same as type 1
    let tag_offset = read_u32_le(inbuf, 0xD0)?;
    // Then we search the tag we receive inside TAG_INFO2
    let tag = get_tag_info_2(tag_offset)?;
    let decrypt_size = read_u32_le(inbuf, 0xB0)?;

    // The same procedure as the other types: expand seed
    let key_id = tag.code as i32;
    let key_info = tag.key;

    let xorbuf = expanded_seed(key_info, key_id, None)?;

    let mut type2 = types::PrxType2::new(inbuf)?;
    type2.decrypt(key_id)?;

    if !type2.is_valid(&xorbuf) {
        return Err(PspError::DecryptionFailed);
    }
    println!("The decryption is valid!!!");

    // memset(header, 0, sizeof(KIRK_CMD1_HEADER));
    let mut final_kirk_header = [0u8; 0x90];

    // memcpy(&header->data_size, type2.kirkMetadata, sizeof(type2.kirkMetadata));
    final_kirk_header[0x70..0x80].copy_from_slice(type2.kirk_metadata());

    // decryptKirkHeader((u8*)header, type2.kirkHeader, xorbuf.cbegin()+0x10, pti->code);
    let xorbuff_after_10 = &xorbuf[0x10..];   
    decrypt_kirk_header(&mut final_kirk_header[..0x40], type2.kirk_header(), xorbuff_after_10, key_id)?; // The first 0x40 bytes are being stored while decrypting

    // header->mode = 1; (Sony stripped this byte in Type 2; 1 enables AES-128-CBC)
    final_kirk_header[0x60..0x64].copy_from_slice(&1u32.to_le_bytes());

    let kirk_cmd = KirkCmd1Header::new(&final_kirk_header);

    // I already did this at line 615. Thus I don't have to validate what i already this before...
    // if kirk_cmd.mode().map_err(|_| PspError::ValidationFailed)? != 1 {
    //     // Como el C++ lo forzaba a 1, si aca no es 1, algo salio mal en el rompecabezas....
    //     return Err(PspError::InvalidMode);
    // }

    let real_size = decrypt_size as usize;

    // El motor AES procesa datos UNICAMENTE en bloques exactos de 16 bytes.
    // Sony no uso un padding estandar (como PKCS#7) que se pueda auto-recortar, 
    // sino que rellenó el final del archivo original con basura aleatoria.
    // Acá calculamos el múltiplo de 16 más cercano hacia arriba. Si le pasamos
    // un bloque incompleto a nuestra librería (que usa NoPadding), explota. 
    // Le pasamos el tamaño rellenado para que desencripte todo sin chistar, 
    // y más abajo ignoramos la basura usando el 'real_size'.
    // Por si las moscas a 16 bytes para el motor AES
    let padded_size = if real_size % 16 == 0 {
        real_size
    } else {
        real_size + (16 - (real_size % 16))
    };

    // Forgot to add this conditional. With this I make sure that the file isn't corrupted
    if inbuf.len() < 0xD0 + padded_size {
        return Err(PspError::CorruptedFile)
    }

    inbuf[0xD0..0x150].copy_from_slice(type2.prx_header());
    // Despues tenemos que pisar los primeros 80 bytes de la parte desencriptada
    inbuf[0xD0..0x120].copy_from_slice(&final_kirk_header[0x20..0x70]);

    // Creación del payload
    let payload = &mut inbuf[0xD0 .. 0xD0 + padded_size];

    // Momento de la verdad...
    kirk_cmd1_decrypt(kirk_cmd.aes_key(), kirk_cmd.cmac_key(), payload)?;

    if let Some(out) = outbuf {
        if out.len() < real_size {
            return Err(PspError::SizeError);
        }

        out[..real_size].copy_from_slice(&payload[..real_size]);
    }

    Ok(real_size)   
}


fn psp_decrypt_type5(inbuf: &mut [u8], outbuf: &mut Option<&mut [u8]>, external_seed: &[u8;16]) -> Result<usize, PspError> {
    if inbuf.len() < 0x150 {
        return Err(PspError::CorruptedFile)
    }

    let tag_offset = read_u32_le(inbuf, 0xD0)?;
    let decrypt_size = read_u32_le(inbuf, 0xB0)?;
    let tag = get_tag_info_2(tag_offset)?;
    
    // Here we use the external seed instead of tag.seed
    let xorbuff = expanded_seed(
        tag.key, 
        tag.code as i32,
        Some(external_seed), // Here we inyect the key that we stole from PSAR
    )?;

    let mut type5 = types::PrxType5::new(inbuf)?;
    
    // Then we decrypt the header by using the external seed
    // Type 5 use internaly KIRK_CMD5, it doesn't use CMD1.
    type5.decrypt_header(tag.code as i32, Some(tag.key), Some(external_seed))?;

    // I have inside enum thiserror from TryFromSliceError. Therefore I can just use '?'
    let xorbuff_before_0x10 = &xorbuff[0..0x10].try_into()?;

    // Once we validate
    if !type5.is_valid(&xorbuff_before_0x10) {
        return Err(PspError::DecryptionFailed);
    }

    let mut final_kirk_header = [0u8;0x90];
    final_kirk_header[0x60..0x70].copy_from_slice(type5.kirk_metadata());
    let xorbuff_after_10 = &xorbuff[0x10..0x20];

    decrypt_kirk_header(
        &mut final_kirk_header[0x00..0x40], 
        type5.kirk_header(), 
        xorbuff_after_10, 
        tag.code as i32
    )?;

    final_kirk_header[0x70] = 1;

    let kirk_cmd = KirkCmd1Header::new(&final_kirk_header);

    let real_size = decrypt_size as usize;
    let padded_size = if real_size % 16 == 0 {
        real_size
    } else {
        real_size + (16 - (real_size % 16))
    };

    // Forgot to add this conditional. With this I make sure that the file isn't corrupted
    if inbuf.len() < 0xD0 + padded_size {
        return Err(PspError::CorruptedFile)
    }

    inbuf[0x40..0xD0].copy_from_slice(&final_kirk_header);
    inbuf[0xD0..0x150].copy_from_slice(type5.prx_header());

    let payload = &mut inbuf[0xD0 .. 0xD0 + padded_size];

    kirk_cmd1_decrypt(kirk_cmd.aes_key(), kirk_cmd.cmac_key(), payload)?;

    if let Some(out) = outbuf {
        if out.len() < real_size {
            return Err(PspError::SizeError);
        }

        out[..real_size].copy_from_slice(&payload[..real_size]);
    }

    Ok(real_size)   
}


fn psp_decrypt_type6(inbuff: &mut [u8], outbuf: &mut [u8], external_seed: &[u8;16]) -> Result<usize, PspError> {
    let decrypt_size = read_i32_le(inbuff, 0xB0)?;
    let tag = read_u32_le(inbuff, 0xD0)?;
    let pti = get_tag_info_2(tag)?;

    // here we check that range is non-zero.. Well, it's disabled... But it says that I have to
    // check above about why... But it doesn't say anything... Liek wtf
    let xorbuff = expanded_seed (
        pti.key, 
        pti.code as i32,
        Some(external_seed), // Here we inyect the key that we stole from PSAR
    )?;
    
	// construct the header format for a type 2 prx
	//PRXType6 type6(inbuf);
	//type6.decrypt(pti->code);

    let mut type6 = PrxType6::new(inbuff)?;
    type6.decrypt(pti.code as i32)?;

    if !type6.is_valid(&xorbuff)? { // &[u8;0x90]
        return Err(PspError::ValidationFailed);
    }

	//constexpr auto offset = sizeof(PSP_Header)-sizeof(KIRK_CMD1_ECDSA_HEADER)-sizeof(type6.prxHeader);
    // PSP_Header size = 0x150
    // KIRK_CMD1_ECDSA_HEADER size = 0x90 (commented inside the original decryption tool)
    // type6.prxHeader size = we can just call it
    // Ok basically this is 0x150, Looked it up inside PrxDecrypter.h -> typedefstruct PSP_Header =
    // 0x150
    //
    // let offset_size = 0x150 - 0x90 - 0x80 = 0x40;
    let offset = 0x40 as usize;


	//KIRK_CMD1_ECDSA_HEADER *header = reinterpret_cast<KIRK_CMD1_ECDSA_HEADER *>(outbuf+offset);
    //pub fn new(decrypted_kirk_block: &[u8]) -> Self {
    //Ok I already told why this decisiton desing rather that just copy the entire struct. I think
    //it's better because it preserves the zero copy idea
    let header = kirk_cmd1_header::new(&mut outbuf[offset..])?;
    header.data.fill(0);
    // 0x40 (offset) + 0x40 = 0x80
    // outbuf[0x80..].copy_from_slice(type6.ecdsa_signature_trail());
    //memcpy(outbuf+offset+0x40, type6.ecdsaSignatureTail, sizeof(type6.ecdsaSignatureTail));
    // basically it copies from outbuf[0+offset+0x40..x] meaning x = type6.ecdsa_signature_trail. In
    // order to perform this: type6.ecdsa_signature_trail = 
    //
    //pub fn ecdsa_signature_trail(&self) -> &[u8] { &self.data[ECDSASIGNATURETRAIL] }
    // so we copy ecdsa_signature_trail and we use size of the len() as a limiter

    // I think I don't need this now
    //let start = offset+0x40;
    let len_ecdsa_sig = type6.ecdsa_signature_trail().len();

    header.data
        .get_mut(0x40..0x40+len_ecdsa_sig)
        .ok_or(PspError::SizeError)?
        .copy_from_slice(type6.ecdsa_signature_trail());

	//memcpy(reinterpret_cast<u8*>(&header->data_size), type6.kirkMetadata, sizeof(type6.kirkMetadata));
    let header_r_ds = kirk_cmd1_header::data_size_r().start;

    //const KIRKMETADATA: Range<usize> = 0xC0..0xD0;
    let km_r = (0xD0 - 0xC0) as usize;

    header.data[
        header_r_ds
            ..
        header_r_ds + km_r
    ].copy_from_slice(type6.kirk_metadata());

	//memcpy(reinterpret_cast<u8*>(header)+sizeof(KIRK_CMD1_ECDSA_HEADER), type6.prxHeader, sizeof(type6.prxHeader));
    // header, inside outbuf is at 0x40 and goes up to 0x40+0x90. Then the index above goes from
    // 0x40 + the size of kirk_cmd1_header (0x90) up to prxheader. So knowing that, the indexes hare
    // 0x40+0x90 up to (0x40+0x90) + type6.prxheader.len().
    // Since I have to use outbuff to perform the copy, I can't have more than 1 outliving mutable
    // references. Therefore I have to drop header BEFORE using outbuf again.
    // Before dropping header, I have to note the len 
    let header_len = header.data.len(); // which is 0x90
    drop(header);

    let start = offset + header_len;
    let prx_header = type6.prx_header();

    outbuf
        .get_mut(start..start + prx_header.len())
        .ok_or(PspError::SizeError)?
        .copy_from_slice(prx_header);

	//decryptKirkHeader(reinterpret_cast<u8*>(header), type6.kirkHeader, xorbuf.cbegin()+0x10, pti->code);
    // It takes the index of header (0x40) as the destination file, then the source is
        // type6.kirkHeader, the xorbuff that it sends goes 0x10 bytes of displacement from the
        // starting point. And the code is from pti.
    decrypt_kirk_header(&mut outbuf[0x40..], &type6.kirk_header(), &xorbuff[0x10..], pti.code as i32)?;

	//header->mode = 1;
	//header->ecdsa_hash = 1;
    // header.mode offset (inside header): 0x60 -> so in outbuff = 0x40+ 0x60 and change it to 1.
    // But remember: mode ix 0x60..0x60+4 since it's u32 so 8*4 = 32.
    // And ecdsa_hash happens the same but with u8: offset (inside header): 0x64
    let header = kirk_cmd1_header::new(&mut outbuf[offset..])?;

    header.data[kirk_cmd1_header::mode_r()] = 1;
    header.data[kirk_cmd1_header::ecdsa_hash_r()] = 1;

    
	//(sceUtilsBufferCopyWithRange(outbuf, size, reinterpret_cast<u8*>(header), size - offset, KIRK_CMD_DECRYPT_PRIVATE) != 0)
    // So it sends outbuff, then size of outbuff, outbuff+0x40, size-offset which makes sense so
    // then it doesn't go past the boundaries
    //int sceUtilsBufferCopyWithRange(u8* outbuff (outbuff), outsize (outbuff.len()), u8* inbuff (header literally, whichmeans outbuff+0x40), int insize (outbuff.len() - 0x40, which makes sense), int cmd(well, decyrpt Private))
    //
    // and sceUtils calls int kirk_CMD1(u8* outbuff, u8* inbuff, int size) like this: 
    // case KIRK_CMD_DECRYPT_PRIVATE: return kirk_CMD1(outbuff, inbuff, insize); break;
    // So what it receives kirk_cmd1 is: outbuff: outbuff, inbuff: outbuff+0x40, insize:
    // outbuff.len() - 0x40;

    let mut keys = [0u8;32];
    
    //AES_cbc_decrypt(&aes_kirk1, inbuff, (u8*)&keys, 16*2); //decrypt AES & CMAC key to temp buffer
    //Which is from AES.h file: void AES_cbc_decrypt(AES_ctx *ctx, const u8 *src, u8 *dst, int size);

    // so &aes_kirk1 is the context, the source is inbuff, and the destination is `keys`, and the
    // size obiously will be 32.
    // &aes_kirk1 basically is this: AES_ctx aes_kirk1; //global it says. Ok is being initialized
    // inside kirk_init2()

    //- Source: inbuff = the start of the 0x90-byte KIRK header (i.e. outbuf + 0x40).
    //- Length: 32 bytes = two AES blocks (16 * 2).
    //- Destination: a separate 32-byte buffer (keys). Do not decrypt in place — inbuff must stay intact because header->ecdsa_hash (inbuff[0x64]), the signatures, data_size, etc. are still needed afterward.
    //- Mode: this code's AES_cbc_decrypt is CBC with IV = 0 (see below), AES-128.

    //AES_cbc_decrypt(&aes_kirk1, inbuff, (u8*)&keys, 16*2); //decrypt AES & CMAC key to temp buffer
    


    Ok(9853)
}


fn decrypt_kirk_header(outbuf: &mut [u8], inbuf: &[u8], xorbuf: &[u8], key_id: i32) -> Result<(), KirkError>{
    for i in 0..0x40 {
        outbuf[i] = inbuf[i] ^ xorbuf[i];
    }

    kirk7(&mut outbuf[0..0x40], key_id)?;

    for i in 0..0x40 {
        outbuf[i] ^= xorbuf[0x40+i];
    }

    Ok(())
}

fn decrypt_kirk_header_type_0(outbuf: &mut [u8], inbuf: &[u8], xorbuf: &[u8], key_id: i32) -> Result<(), KirkError> {
    for i in 0..0x70 {
        outbuf[i] = inbuf[i] ^ xorbuf[i+0x14];
    }

    kirk7(outbuf, key_id)?;

    for i in 0..0x70 { 
        outbuf[i] ^= xorbuf[0x20+i];
    }

    Ok(())
}

// 144 bytes just to make it clear
fn expanded_seed(seed: &[u8; 16], key: i32, bonus_seed: Option<&[u8;16]>) -> Result<[u8; 0x90], KirkError> {
    let mut expanded_seed = [0u8; 0x90];

    // Lógica para la expansión de la seed
    // Vamos saltando de 16 a 16, comenzando desde el principio
    // En C++, hacían un for (auto i = 0u; i < expandedSeed.size(); i += 0x10)
    for i in (0..0x90).step_by(0x10) {
        expanded_seed[i..i+0x10].copy_from_slice(seed);
        // Despues modificamos el primer byte de este bloque para que actúe como contador
        expanded_seed[i] = (i / 0x10) as u8;
    }

    // TODO: Implementar kirk7. 
    // En C++ sería: kirk7(expandedSeed.data(), expandedSeed.data(), expandedSeed.size(), key);
    // En Rust sería algo parecido a esto:
    kirk7(&mut expanded_seed, key)?;

    if let Some(bonus) = bonus_seed {
        // Recorremos los 144 bytes de la semilla ya expandida y encriptada
        for i in 0..0x90 {
            // Hacemos un XOR (^=) entre el byte actual y el byte correspondiente del bonus.
            // Como el bonus solo tiene 16 bytes, usamos el módulo (%) para que repita del 0 al 15
            expanded_seed[i] ^= bonus[i % 0x10];
        }
    }
    // Retornamos el arreglo estático
    Ok(expanded_seed)
}


// This is going to be the only public function
pub fn decrypt_prx(
    inbuf: &mut [u8], 
    outbuf: &mut Option<&mut [u8]>, 
    seed: &mut Option<&[u8; 16]>
) -> Result<usize, PspError>{
    let tag = read_u32_le(inbuf, 0xD0)?;
    println!("Tag detectado: 0x{:08X}", tag);

    psp_decrypt_type0(&mut *inbuf, outbuf)
        .or_else(|_| psp_decrypt_type1(&mut *inbuf, outbuf))
        .or_else(|_| psp_decrypt_type2(&mut *inbuf, outbuf))
        .or_else(|_| {
            // If it makes it all the way down here, it demands the seed
            let actual_seed = seed.ok_or(PspError::MissingSeed)?;
            psp_decrypt_type5(&mut *inbuf, outbuf, actual_seed)
        })
}


fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, PspError> {
    let bytes: [u8; 4] = buf
        .get(offset..offset + 4)
        .ok_or(PspError::SizeError)?
        .try_into()?;
    Ok(u32::from_le_bytes(bytes))
}


fn read_i32_le(buf: &[u8], offset: usize) -> Result<i32, PspError> {
    Ok
    (
        i32::from_le_bytes (
                buf.get(offset..offset+4).ok_or(PspError::SizeError)?.try_into()?
        )
    )
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_type0_fails_on_short_buffer() {
        let mut short_buf = vec![0u8; 0xB3];
        let result = psp_decrypt_type0(&mut short_buf, &mut None);

        assert!(matches!(result, Err(PspError::SizeError)));
    }

    #[test]
    fn decrypt_type0_fails_on_unknown_tag() {
        let mut buf = vec![0u8; 0x400];
        // Hehe CAFE = Coffe but in spanish. 
        buf[0xD0..0xD4].copy_from_slice(&0xCAFEu32.to_le_bytes());
        let result = psp_decrypt_type0(&mut buf, &mut None);
        assert!(matches!(result, Err(PspError::TagNotFound)))
    }

    #[test]
    fn read_u32_fails_wrong_buff_too_long() {
        let normal_buff = vec![0u8; 0x150];
        let result = read_u32_le(&normal_buff, 0x150+1);
        assert!(matches!(result, Err(PspError::SizeError)))
    }

    #[test]
    fn decrypt_type0_fails_validation_on_corrupted_header() {
        let mut buf = vec![0u8; 0x150];
        let valid_tag = crate::keys::G_TAG_INFO[0].tag;
        buf[0xD0..0xD0+4].copy_from_slice(&valid_tag.to_le_bytes());
        
        let result = psp_decrypt_type0(&mut buf, &mut None);
        assert!(matches!(result, Err(PspError::ValidationFailed)));
    }

    #[test]
    fn decrypt_prx_fails_on_missing_seed() {
        let mut buf = vec![0u8; 0x150];
        let result = decrypt_prx(&mut buf, &mut None, &mut None);
        assert!(matches!(result, Err(PspError::MissingSeed)));
    }

}
