use std::fs;

pub fn crack_xor(ciphertext: &str) -> String {
    //first we need to populate a vector of bytes. Each byte will service as an index (key) to its frequency in this vector
    let ulysses = fs::read_to_string("data/ulysses.txt").unwrap();
    let mut ulysses_frequencies = vec![0.0; 256]; //vec with 256 copies of 0.0
    for byte in ulysses.bytes() { //.bytes() gives us an iterator as opposed to .asbyte()
        ulysses_frequencies[byte as usize] += 1.0;
    }
    for freq in &mut ulysses_frequencies {
        *freq = *freq / (ulysses.as_bytes().len() as f32);
    }

    //now let's xor with every possible key, populate a vec with each key's score, and pick the max of the vec as our key
    let ciphertext_bytes = hex_to_byte(ciphertext);
    let mut key_scores = Vec::new();
    let mut key = 0u8;
    while key < 255 {
        let key_buffer = vec![key; ciphertext_bytes.len()];
        let xor_result = xor_bytes(&ciphertext_bytes, &key_buffer);

        //now that we have the xor_result, make a frequency map of its bytes
        let mut result_freqs = vec![0.0; 256];
        for byte in &xor_result {
            result_freqs[*byte as usize] += 1.0;
        }
        for freq in &mut result_freqs {
            *freq = *freq / (xor_result.len() as f32);
        }

        let mut score = 0.0;
        for i in 0..result_freqs.len() {
            score += (result_freqs[i] - ulysses_frequencies[i]).abs();
        }
        key_scores.push(score);
        key += 1;
    }
    
    let mut min_val = f32::MAX;
    let mut real_key = 0;
    for i in 0..key_scores.len() {
        if key_scores[i] < min_val {
            min_val = key_scores[i];
            real_key = i;
        }
    }
    let real_key_buffer = vec![real_key as u8; ciphertext_bytes.len()];
    let plaintext_bytes = xor_bytes(&ciphertext_bytes, &real_key_buffer);
    let plaintext = String::from_utf8(plaintext_bytes).unwrap();
    return plaintext;
}

pub fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    for i in 0..a.len() {
        result.push(a[i] ^ b[i]);
    }
    result
}

pub fn xor_buffers(a: &str, b: &str) -> String {
    let hex_a = hex_to_byte(a);
    let hex_b = hex_to_byte(b);
    let mut result = String::new();

    for i in 0..hex_a.len() {
        result.push_str(&format!("{:02x}", hex_a[i] ^ hex_b[i])); //need it not as a char but this format option allows us to keep it as a hex literal
    }
    return result;
}

// the reference & is a pointer that borrows data, we don't have owernship/access to the string passed in but instead a pointer to its data &str
pub fn hex_to_byte(hex: &str) -> Vec<u8> {
    let input = hex.as_bytes();
    let mut bytes = Vec::new();

    for i in (0..input.len()).step_by(2) {
        let pair = &input[i..i + 2]; 
        let first = (pair[0] as char).to_digit(16).unwrap();
        let second = (pair[1] as char).to_digit(16).unwrap();
        // let decimal = first * 16 + second;
        let decimal = (first << 4) | second; //bitwise way to do it

        //e.g.
        // let's say we have 4f as a pair
        // 4f = 79, so our end result should be 1001111
        // in binary: 4 = 0100, f = 1111, combine the two for your eight bit byte
        
        bytes.push(decimal as u8);
    }

    return bytes;
}

pub fn byte_to_64(bytes: &[u8]) -> String {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();

    // we get a vec of bytes: [121, 43, etc.]
    for chunk in bytes.chunks_exact(3) { //iterates through by 3s, keeping the contiguous bytes
        let a = (chunk[0] as u32) << 16;
        let b = (chunk[1] as u32) << 8;
        let c = chunk[2] as u32;
        let combined = a | b | c;

        let mask = 0b111111; //0b is rust's binary literal syntax, could have also done this: let mask = 63
        let a_64 = (combined & (mask << 18)) >> 18;
        let b_64 = (combined & (mask << 12)) >> 12;
        let c_64 = (combined & (mask << 6)) >> 6;
        let d_64 = combined & mask;

        result.push(alphabet[a_64 as usize] as char);
        result.push(alphabet[b_64 as usize] as char);
        result.push(alphabet[c_64 as usize] as char);
        result.push(alphabet[d_64 as usize] as char);
    }

    return result;
}