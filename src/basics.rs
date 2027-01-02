use std::fs;

pub fn hamming_distance(a: &str, b: &str) -> u32 {
    let mut total_diff = 0;
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    for i in 0..a.len() {
        let byte_xor = a_bytes[i] ^ b_bytes[i];
        total_diff += byte_xor.count_ones();
    }
    total_diff
}

pub fn xor_encryption(plaintext: &str, key: &str) -> Vec<u8> {
    let mut ciphertext: Vec<u8> = Vec::new();

    let key_bytes = key.as_bytes();
    let mut i = 0;
    for byte in plaintext.bytes() {
        let encoded_byte = byte ^ key_bytes[i];
        ciphertext.push(encoded_byte);
        i = (i + 1) % key.len();
    }
    ciphertext
}

pub fn byte_to_hex(input: &[u8]) -> String {
    let mut result = String::new();
    for byte in input {
        let hex = format!("{:02x}", byte);
        result.push_str(&hex);
    }
    result
}

pub fn sift_xor_junk(filepath: &str) -> (String, f32) {
    let contents = fs::read_to_string(filepath).unwrap();
    let mut max_confidence = f32::MIN;
    let mut max_conf_idx = 0;

    let lines: Vec<&str> = contents.lines().collect();
    for i in 0..lines.len() {
        let confidence = crack_xor(lines[i]).1;
        if confidence > max_confidence {
            max_confidence = confidence;
            max_conf_idx = i;
        }
    }

    crack_xor(lines[max_conf_idx])
}

pub fn crack_xor(ciphertext: &str) -> (String, f32) {
    //first we need to populate a vector of bytes. Each byte will service as an index (key) to its frequency in this vector
    let ulysses = fs::read_to_string("data/ulysses.txt").unwrap();
    let mut ulysses_frequencies = vec![0.0; 256]; //vec with 256 copies of 0.0
    for byte in ulysses.bytes() {
        //.bytes() gives us an iterator as opposed to .asbyte()
        ulysses_frequencies[byte as usize] += 1.0;
    }
    for freq in &mut ulysses_frequencies {
        *freq = *freq / (ulysses.as_bytes().len() as f32);
    }

    //new scoring alg
    let mut key_scores = vec![0.0; 256];
    let ciphertext_bytes = hex_to_byte(ciphertext);
    for key in 0u8..=255 {
        let key_mask = vec![key; ciphertext_bytes.len()];
        let xor_result = xor_bytes(&ciphertext_bytes, &key_mask);

        let mut score = 0.0;
        for byte in &xor_result {
            //for every byte in our result we want to reward bytes that commonly appeared in ulysses
            score += ulysses_frequencies[*byte as usize];
        }
        score /= xor_result.len() as f32;
        key_scores[key as usize] = score;
    }

    let mut max_score = f32::MIN;
    let mut real_key = 0;
    for i in 0..key_scores.len() {
        let score = key_scores[i];
        if score > max_score {
            max_score = score;
            real_key = i;
        }
    }

    let real_key_buffer = vec![real_key as u8; ciphertext_bytes.len()];
    let plaintext_bytes = xor_bytes(&ciphertext_bytes, &real_key_buffer);
    // let plaintext = String::from_utf8(plaintext_bytes).unwrap();
    let plaintext = String::from_utf8_lossy(&plaintext_bytes).to_string();
    return (plaintext, max_score);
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
    for chunk in bytes.chunks_exact(3) {
        //iterates through by 3s, keeping the contiguous bytes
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
