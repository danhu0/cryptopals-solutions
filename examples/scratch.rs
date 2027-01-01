use cryptopals::encoding;
use std::fs;

fn main() {
    let contents = fs::read_to_string("data/challenge_4.txt").unwrap();
    let lines: Vec<&str> = contents.lines().collect();
    let first_line = lines[0];
    println!("{}", first_line);
    let cracked = encoding::crack_xor(first_line);
    println!("{}", cracked);

    // println!("{}",encoding::crack_xor("1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736").0);
}