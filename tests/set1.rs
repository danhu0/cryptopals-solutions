use cryptopals::basics;

#[test]
fn challenge_1() {
    let decimal = basics::hex_to_byte(
        "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d",
    );
    let base64 = basics::byte_to_64(&decimal);

    assert_eq!(
        base64,
        "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t"
    );
}

#[test]
fn challenge_2() {
    assert_eq!(
        basics::xor_buffers(
            "1c0111001f010100061a024b53535009181c",
            "686974207468652062756c6c277320657965"
        ),
        "746865206b696420646f6e277420706c6179"
    );
}

#[test]
fn challenge_3() {
    assert_eq!(
        basics::crack_xor("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736").0,
        "Cooking MC's like a pound of bacon"
    );
}

#[test]
fn challenge_4() {
    assert_eq!(
        basics::sift_xor_junk("data/challenge_4.txt").0,
        "Now that the party is jumping\n"
    );
}

#[test]
fn challenge_5() {
    let raw_encoding = basics::xor_encryption(
        "Burning 'em, if you ain't quick and nimble
I go crazy when I hear a cymbal",
        "ICE",
    );
    let hex_encoding = basics::byte_to_hex(&raw_encoding);
    assert_eq!(
        hex_encoding,
        "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f"
    );
}
