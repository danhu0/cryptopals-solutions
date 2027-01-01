use cryptopals::encoding;

#[test]
fn challenge_1() {
    let decimal = encoding::hex_to_byte("49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d");
    let base64 = encoding::byte_to_64(&decimal);

    assert_eq!(base64, "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t");
}

#[test]
fn challenge_2() {
    assert_eq!(encoding::xor_buffers("1c0111001f010100061a024b53535009181c", "686974207468652062756c6c277320657965"), "746865206b696420646f6e277420706c6179");
}

#[test]
fn challenge_3() {
    assert_eq!(encoding::crack_xor("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736").0, "Cooking MC's like a pound of bacon");
}