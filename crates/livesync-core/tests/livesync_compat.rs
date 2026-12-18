//! LiveSync compatibility tests.
//!
//! Verifies our Rust implementation produces identical results to
//! obsidian-livesync's TypeScript implementation.

use livesync_core::chunking::{split_cdc, split_v2, split_v2_with_file_type, FileType};
use livesync_core::{obfuscated_doc_id, HashAlgorithm, HashManager};

/// Test vectors generated from LiveSync TypeScript implementation.
mod test_vectors {
    /// Rolling hash test vectors for "hello world this is a test"
    /// Generated from TypeScript with PRIME=31, windowSize=48
    pub const ROLLING_HASH_TEST: &[(usize, u32)] = &[
        (0, 104),
        (1, 3325),
        (2, 103183),
        (3, 3198781),
        (4, 99162322),
        (5, 3074032014),
        (6, 805712041),
        (7, 3502236902),
        (8, 1195161676),
        (9, 2690273696),
        (10, 1794106052),
        (11, 4077680092),
        (12, 1854031384),
        (13, 1640398160),
        (14, 3607702809),
        (15, 169637498),
        (16, 963795174),
        (17, 4107846723),
        (18, 2789196944),
        (19, 565759376),
        (20, 358671569),
        (21, 2528884079),
        (22, 1085995237),
        (23, 3601081376),
        (24, 4259340371),
        (25, 3190532737),
    ];

    /// Input string for rolling hash test
    pub const ROLLING_HASH_INPUT: &str = "hello world this is a test";

    /// Salt used for passphrase hashing
    pub const SALT_OF_ID: &str = "a83hrf7f\x03y7sa8g31";

    use livesync_core::HashAlgorithm;

    // BEGIN GENERATED CHUNK_ID_VECTORS
    /// Chunk IDs as livesync-commonlib 3b17c7bdb6e9910628f5bb14a8faf9efbd84f46f computes them with
    /// octagonal-wheels 0.1.57: its `HashManager` run under bun by
    /// `chunk_vectors.ts` next to this file. Regenerate with that script.
    /// (content, passphrase or "", algorithm, expected chunk ID)
    pub const CHUNK_ID_VECTORS: &[(&str, &str, HashAlgorithm, &str)] = &[
        (
            "hello\n",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+33wzhil17xw91",
        ),
        (
            "hello\n",
            "correct horse",
            HashAlgorithm::XXHash32,
            "h:+qhbse6",
        ),
        (
            "hello\n",
            "correct horse",
            HashAlgorithm::Legacy,
            "h:+-nq3ud",
        ),
        (
            "hello\n",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+Kdu8y07r5yqEHpaGnZv06vgLRJ8=",
        ),
        (
            "hello\n",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+6wjrier9awq0",
        ),
        (
            "é",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+2pyctrz2vkbr7",
        ),
        ("é", "correct horse", HashAlgorithm::XXHash32, "h:+1ddewk6"),
        ("é", "correct horse", HashAlgorithm::Legacy, "h:+p25y36"),
        (
            "é",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+nRDiIiveTkfGRqXXFQKDFSOBUVA=",
        ),
        (
            "é",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+1ryi86s72grhc",
        ),
        (
            "Ünïcødé text\r\n",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+3qpn6q8utvpxq",
        ),
        (
            "Ünïcødé text\r\n",
            "correct horse",
            HashAlgorithm::XXHash32,
            "h:+1bxmow2",
        ),
        (
            "Ünïcødé text\r\n",
            "correct horse",
            HashAlgorithm::Legacy,
            "h:+rdobpp",
        ),
        (
            "Ünïcødé text\r\n",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+lRWIn3iXKSm2oiW+e1SDk0R6rxA=",
        ),
        (
            "Ünïcødé text\r\n",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+1gqx4e8l8vhy2",
        ),
        (
            "日本語のノート",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+1rq6wjsv09zl6",
        ),
        (
            "日本語のノート",
            "correct horse",
            HashAlgorithm::XXHash32,
            "h:+16wpv8g",
        ),
        (
            "日本語のノート",
            "correct horse",
            HashAlgorithm::Legacy,
            "h:+-b2eavp",
        ),
        (
            "日本語のノート",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+AB8NRBhmh2WniR9fPz/tTiNCTbw=",
        ),
        (
            "日本語のノート",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+y2kzyy18cuvpj",
        ),
        (
            "emoji 😀 here",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+2ep13ndnuooxv",
        ),
        (
            "emoji 😀 here",
            "correct horse",
            HashAlgorithm::XXHash32,
            "h:+shodcs",
        ),
        (
            "emoji 😀 here",
            "correct horse",
            HashAlgorithm::Legacy,
            "h:+-oozpht",
        ),
        (
            "emoji 😀 here",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+b1y2qZXQxCz79P4vir+NmZUisWk=",
        ),
        (
            "emoji 😀 here",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+l2ujnq1p4jq1v",
        ),
        (
            "",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+3f1ozxiq6zc7g",
        ),
        ("", "correct horse", HashAlgorithm::XXHash32, "h:+bx743y"),
        ("", "correct horse", HashAlgorithm::Legacy, "h:+tr0kc1"),
        (
            "",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+KVB94uWvfO9Y/XKE+WYGIk6aqeE=",
        ),
        (
            "",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+x8e167ek578p",
        ),
        (
            "a",
            "correct horse",
            HashAlgorithm::XXHash64,
            "h:+34dhdk2kynqe9",
        ),
        ("a", "correct horse", HashAlgorithm::XXHash32, "h:+b50kpj"),
        ("a", "correct horse", HashAlgorithm::Legacy, "h:+gx2lyb"),
        (
            "a",
            "correct horse",
            HashAlgorithm::Sha1,
            "h:+JNUcfUCDjaKuu4jOfKKbIOubIxo=",
        ),
        (
            "a",
            "correct horse",
            HashAlgorithm::MixedPureJs,
            "h:+xw7lx8vab0ig",
        ),
        (
            "hello\n",
            "pässwörd",
            HashAlgorithm::XXHash64,
            "h:+v8doxc37s1jd",
        ),
        ("hello\n", "pässwörd", HashAlgorithm::XXHash32, "h:+14jwj9y"),
        ("hello\n", "pässwörd", HashAlgorithm::Legacy, "h:+-fmvn2o"),
        (
            "hello\n",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+eKHIObrTA7zRCTS+/fsl76NzdPY=",
        ),
        (
            "hello\n",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+181vjjxa4z5ea",
        ),
        ("é", "pässwörd", HashAlgorithm::XXHash64, "h:+3ulm52w81v04z"),
        ("é", "pässwörd", HashAlgorithm::XXHash32, "h:+s7u885"),
        ("é", "pässwörd", HashAlgorithm::Legacy, "h:+qqzr1l"),
        (
            "é",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+rUdpeDYEc7eV7FdrJRnD4T0OUrg=",
        ),
        (
            "é",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+i4gndn1r4e2u8",
        ),
        (
            "Ünïcødé text\r\n",
            "pässwörd",
            HashAlgorithm::XXHash64,
            "h:+3notzqv9l8chv",
        ),
        (
            "Ünïcødé text\r\n",
            "pässwörd",
            HashAlgorithm::XXHash32,
            "h:+1ttw8ck",
        ),
        (
            "Ünïcødé text\r\n",
            "pässwörd",
            HashAlgorithm::Legacy,
            "h:+oksi0m",
        ),
        (
            "Ünïcødé text\r\n",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+n9kKx2VgPiwAuwVsrOaxOKNd7fo=",
        ),
        (
            "Ünïcødé text\r\n",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+1qi3d3q1eowwn9",
        ),
        (
            "日本語のノート",
            "pässwörd",
            HashAlgorithm::XXHash64,
            "h:+3csr39orpyqry",
        ),
        (
            "日本語のノート",
            "pässwörd",
            HashAlgorithm::XXHash32,
            "h:+1l6a54",
        ),
        (
            "日本語のノート",
            "pässwörd",
            HashAlgorithm::Legacy,
            "h:+-8a8lio",
        ),
        (
            "日本語のノート",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:++Qy3xvunBep5TRw9b4msEsFgMkw=",
        ),
        (
            "日本語のノート",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+1cmm0pn1euciil",
        ),
        (
            "emoji 😀 here",
            "pässwörd",
            HashAlgorithm::XXHash64,
            "h:+3o78mreu8m45j",
        ),
        (
            "emoji 😀 here",
            "pässwörd",
            HashAlgorithm::XXHash32,
            "h:+127q0ba",
        ),
        (
            "emoji 😀 here",
            "pässwörd",
            HashAlgorithm::Legacy,
            "h:+-remgmk",
        ),
        (
            "emoji 😀 here",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+0SkXQz10Lmi2oKoOGNu6e3satsc=",
        ),
        (
            "emoji 😀 here",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+8izk0m1red54d",
        ),
        ("", "pässwörd", HashAlgorithm::XXHash64, "h:+vk25ztaw0h7i"),
        ("", "pässwörd", HashAlgorithm::XXHash32, "h:+gdj9xv"),
        ("", "pässwörd", HashAlgorithm::Legacy, "h:+mh4ive"),
        (
            "",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+jxOYvIO1XQIFZzfLm9OZg3ZjOfo=",
        ),
        (
            "",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+mpksen1og29xp",
        ),
        ("a", "pässwörd", HashAlgorithm::XXHash64, "h:+vzr7us44xao7"),
        ("a", "pässwörd", HashAlgorithm::XXHash32, "h:+11oqa5n"),
        ("a", "pässwörd", HashAlgorithm::Legacy, "h:+1vfheg"),
        (
            "a",
            "pässwörd",
            HashAlgorithm::Sha1,
            "h:+h9pd8xxsCTkP/+pLAuHYeE0WVg4=",
        ),
        (
            "a",
            "pässwörd",
            HashAlgorithm::MixedPureJs,
            "h:+1ac0rkhb2sog8",
        ),
        (
            "hello\n",
            "😀😀",
            HashAlgorithm::XXHash64,
            "h:+1rx3d5mt2r844",
        ),
        ("hello\n", "😀😀", HashAlgorithm::XXHash32, "h:+hdau0r"),
        ("hello\n", "😀😀", HashAlgorithm::Legacy, "h:+qu32u3"),
        (
            "hello\n",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+iiTRtC4tZM+I28LuM9rnKvAVrlA=",
        ),
        (
            "hello\n",
            "😀😀",
            HashAlgorithm::MixedPureJs,
            "h:+rjihp97izeu7",
        ),
        ("é", "😀😀", HashAlgorithm::XXHash64, "h:+igrbrg17wmva"),
        ("é", "😀😀", HashAlgorithm::XXHash32, "h:+x6va8q"),
        ("é", "😀😀", HashAlgorithm::Legacy, "h:+-folt1a"),
        (
            "é",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+8W15H3i/8disA2hG56mrMACu2Xc=",
        ),
        ("é", "😀😀", HashAlgorithm::MixedPureJs, "h:+12tmh3c148yln0"),
        (
            "Ünïcødé text\r\n",
            "😀😀",
            HashAlgorithm::XXHash64,
            "h:+3acx5pk54li5c",
        ),
        (
            "Ünïcødé text\r\n",
            "😀😀",
            HashAlgorithm::XXHash32,
            "h:+1qjeaij",
        ),
        (
            "Ünïcødé text\r\n",
            "😀😀",
            HashAlgorithm::Legacy,
            "h:+-4rzqb",
        ),
        (
            "Ünïcødé text\r\n",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+dETjj1vH5rShUeOhmvoXhXKTbuM=",
        ),
        (
            "Ünïcødé text\r\n",
            "😀😀",
            HashAlgorithm::MixedPureJs,
            "h:+1px1ng71opomdl",
        ),
        (
            "日本語のノート",
            "😀😀",
            HashAlgorithm::XXHash64,
            "h:+lfwe9g4mn8wj",
        ),
        (
            "日本語のノート",
            "😀😀",
            HashAlgorithm::XXHash32,
            "h:+vovyqf",
        ),
        ("日本語のノート", "😀😀", HashAlgorithm::Legacy, "h:+j7biwr"),
        (
            "日本語のノート",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+BuPP8qMA9GwLiu5KwkmSaVG5Mfo=",
        ),
        (
            "日本語のノート",
            "😀😀",
            HashAlgorithm::MixedPureJs,
            "h:+1g0zq5gtaz1mj",
        ),
        (
            "emoji 😀 here",
            "😀😀",
            HashAlgorithm::XXHash64,
            "h:+2bkep2my7grte",
        ),
        (
            "emoji 😀 here",
            "😀😀",
            HashAlgorithm::XXHash32,
            "h:+1ubuny3",
        ),
        ("emoji 😀 here", "😀😀", HashAlgorithm::Legacy, "h:+g4x4cf"),
        (
            "emoji 😀 here",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+sMMRuuJwzcf3xBoPy5HPagv50zw=",
        ),
        (
            "emoji 😀 here",
            "😀😀",
            HashAlgorithm::MixedPureJs,
            "h:+6rxx3jwdxia3",
        ),
        ("", "😀😀", HashAlgorithm::XXHash64, "h:+3jlhu5h1ejuzs"),
        ("", "😀😀", HashAlgorithm::XXHash32, "h:+emea8d"),
        ("", "😀😀", HashAlgorithm::Legacy, "h:+-2r8hlr"),
        (
            "",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+5V/xsxnq2DzWYlZauYv2BJ7B/io=",
        ),
        ("", "😀😀", HashAlgorithm::MixedPureJs, "h:+w8fkb01h6l3rt"),
        ("a", "😀😀", HashAlgorithm::XXHash64, "h:+3t5sfuoex28tr"),
        ("a", "😀😀", HashAlgorithm::XXHash32, "h:+1nouaij"),
        ("a", "😀😀", HashAlgorithm::Legacy, "h:+-q4r0i5"),
        (
            "a",
            "😀😀",
            HashAlgorithm::Sha1,
            "h:+AjENXWpztFWobEzLYZ9pUKgZXic=",
        ),
        ("a", "😀😀", HashAlgorithm::MixedPureJs, "h:+7bv2881lybies"),
        ("hello\n", "", HashAlgorithm::XXHash64, "h:3t0xsqn1jqas1"),
        ("hello\n", "", HashAlgorithm::XXHash32, "h:1o6o98y"),
        ("hello\n", "", HashAlgorithm::Legacy, "h:-tulce9"),
        (
            "hello\n",
            "",
            HashAlgorithm::Sha1,
            "h:dhH6MJDjgEpOXCZ2FNoBFYdESho=",
        ),
        ("hello\n", "", HashAlgorithm::MixedPureJs, "h:dadcyv45lo1m"),
        ("é", "", HashAlgorithm::XXHash64, "h:381r9lsyzcs5g"),
        ("é", "", HashAlgorithm::XXHash32, "h:b83ox2"),
        ("é", "", HashAlgorithm::Legacy, "h:ebvacm"),
        (
            "é",
            "",
            HashAlgorithm::Sha1,
            "h:UV472YCaEQ9KHmQuFTluQqfFGqU=",
        ),
        ("é", "", HashAlgorithm::MixedPureJs, "h:ho3vgmrlmngf"),
        (
            "Ünïcødé text\r\n",
            "",
            HashAlgorithm::XXHash64,
            "h:1img04bp5n4ry",
        ),
        ("Ünïcødé text\r\n", "", HashAlgorithm::XXHash32, "h:7vfwbw"),
        ("Ünïcødé text\r\n", "", HashAlgorithm::Legacy, "h:35d395"),
        (
            "Ünïcødé text\r\n",
            "",
            HashAlgorithm::Sha1,
            "h:pQqMYsvb+lylbLOfXMpL0PZvMgA=",
        ),
        (
            "Ünïcødé text\r\n",
            "",
            HashAlgorithm::MixedPureJs,
            "h:1m3yl09iyy4pq",
        ),
        (
            "日本語のノート",
            "",
            HashAlgorithm::XXHash64,
            "h:1hpel6nxhssh4",
        ),
        ("日本語のノート", "", HashAlgorithm::XXHash32, "h:1oisdbx"),
        ("日本語のノート", "", HashAlgorithm::Legacy, "h:-lo0eap"),
        (
            "日本語のノート",
            "",
            HashAlgorithm::Sha1,
            "h:Yz9W91IwgiNHSRxzalQk4uYIWeA=",
        ),
        (
            "日本語のノート",
            "",
            HashAlgorithm::MixedPureJs,
            "h:yv5gdqjmw55x",
        ),
        (
            "emoji 😀 here",
            "",
            HashAlgorithm::XXHash64,
            "h:1de42t8fl205r",
        ),
        ("emoji 😀 here", "", HashAlgorithm::XXHash32, "h:uf3yo3"),
        ("emoji 😀 here", "", HashAlgorithm::Legacy, "h:-dlvyud"),
        (
            "emoji 😀 here",
            "",
            HashAlgorithm::Sha1,
            "h:+8g56W/emhEAlaZqVH0wpRC7IdQ=",
        ),
        (
            "emoji 😀 here",
            "",
            HashAlgorithm::MixedPureJs,
            "h:tkh2sctlpiec",
        ),
        ("", "", HashAlgorithm::XXHash64, "h:25xaz83tmm99l"),
        ("", "", HashAlgorithm::XXHash32, "h:6yjtc1"),
        ("", "", HashAlgorithm::Legacy, "h:ry8zp"),
        (
            "",
            "",
            HashAlgorithm::Sha1,
            "h:D+/SfK1JFZRgSfA1K+3A+lnWAeI=",
        ),
        ("", "", HashAlgorithm::MixedPureJs, "h:bohyh61eitvns"),
        ("a", "", HashAlgorithm::XXHash64, "h:3mzkdyda1wmur"),
        ("a", "", HashAlgorithm::XXHash32, "h:l5z4k4"),
        ("a", "", HashAlgorithm::Legacy, "h:nlkdw7"),
        (
            "a",
            "",
            HashAlgorithm::Sha1,
            "h:v95Sm/u3/gnpCv02Xsr7puumR7I=",
        ),
        ("a", "", HashAlgorithm::MixedPureJs, "h:1rtkcsv71ikgn"),
    ];
    // END GENERATED CHUNK_ID_VECTORS
}

// ============================================================================
// Hash Compatibility Tests
// ============================================================================

#[test]
fn test_salt_bytes_match_typescript() {
    // TypeScript: const SALT_OF_ID = "a83hrf7f\u0003y7sa8g31";
    // Rust: const SALT_OF_ID: &str = "a83hrf7f\x03y7sa8g31";
    let salt = test_vectors::SALT_OF_ID;
    let bytes = salt.as_bytes();

    // Verify the escape sequence produces the expected bytes
    // "a83hrf7f" (8) + "\x03" (1) + "y7sa8g31" (8) = 17 bytes
    assert_eq!(bytes.len(), 17, "salt should be 17 bytes");
    assert_eq!(bytes[8], 0x03, "\\x03 should be byte value 3");

    // Verify the full string
    assert_eq!(salt, "a83hrf7f\x03y7sa8g31");
}

#[test]
fn test_hash_manager_deterministic() {
    // Same passphrase should produce same hash results
    let manager1 = HashManager::new(HashAlgorithm::XXHash64, Some("testpassphrase"));
    let manager2 = HashManager::new(HashAlgorithm::XXHash64, Some("testpassphrase"));

    let id1 = manager1.compute_chunk_id("test content");
    let id2 = manager2.compute_chunk_id("test content");

    assert_eq!(id1, id2, "same passphrase should produce same chunk IDs");
}

#[test]
fn test_chunk_id_format() {
    // Unencrypted: h:{hash}
    let manager = HashManager::new(HashAlgorithm::XXHash64, None);
    let id = manager.compute_chunk_id("test content");
    assert!(id.starts_with("h:"), "unencrypted should start with h:");
    assert!(
        !id.starts_with("h:+"),
        "unencrypted should NOT have + prefix"
    );

    // Encrypted: h:+{hash}
    let manager_enc = HashManager::new(HashAlgorithm::XXHash64, Some("secret"));
    let id_enc = manager_enc.compute_chunk_id("test content");
    assert!(id_enc.starts_with("h:+"), "encrypted should start with h:+");
}

// ============================================================================
// V2 Chunking Compatibility Tests
// ============================================================================

#[test]
fn test_v2_basic_splitting() {
    let content = "line1\nline2\nline3\nline4\nline5\n";
    let chunks = split_v2(content, 15);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);

    // V2 should split at newlines
    for chunk in &chunks[..chunks.len() - 1] {
        assert!(
            chunk.ends_with('\n'),
            "non-final chunks should end with newline"
        );
    }
}

#[test]
fn test_v2_markdown_code_blocks() {
    let content = r#"# Header

Some text before code.

```rust
fn main() {
    println!("Hello");
}
```

More text after code.
"#;

    let chunks = split_v2_with_file_type(content, 50, FileType::Markdown);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

#[test]
fn test_v2_json_delimiter() {
    let content = r#"{"key1":"value1","key2":"value2","key3":"value3"}"#;
    let chunks = split_v2_with_file_type(content, 20, FileType::Json);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

// ============================================================================
// V3 Rabin-Karp Compatibility Tests
// ============================================================================

#[test]
fn test_rabin_karp_deterministic() {
    let content = "The quick brown fox jumps over the lazy dog. ".repeat(100);

    let chunks1 = split_cdc(&content, 100, 500, 2000);
    let chunks2 = split_cdc(&content, 100, 500, 2000);

    assert_eq!(chunks1, chunks2, "CDC should be deterministic");
}

#[test]
fn test_rabin_karp_reconstruction() {
    let content = "Test content with various characters: αβγδ 日本語 🎉".repeat(500);

    let chunks = split_cdc(&content, 100, 500, 2000);

    // Verify all chunks are valid UTF-8
    for chunk in &chunks {
        assert!(chunk.chars().count() > 0, "chunk should be valid UTF-8");
    }

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

#[test]
fn test_rabin_karp_respects_min_size() {
    let content = "x".repeat(50000);
    let min_size = 500;

    let chunks = split_cdc(&content, min_size, 2000, 8000);

    // All chunks except possibly the last should be >= min_size
    for chunk in &chunks[..chunks.len().saturating_sub(1)] {
        assert!(
            chunk.len() >= min_size,
            "chunk {} < min_size {}",
            chunk.len(),
            min_size
        );
    }
}

#[test]
fn test_rabin_karp_respects_max_size() {
    let content = "y".repeat(100000);
    let max_size = 5000;

    let chunks = split_cdc(&content, 100, 2000, max_size);

    for chunk in &chunks {
        // Allow small margin for UTF-8 boundary adjustment
        assert!(
            chunk.len() <= max_size + 10,
            "chunk {} > max_size {}",
            chunk.len(),
            max_size
        );
    }
}

#[test]
fn test_rabin_karp_content_shift_stability() {
    // CDC property: similar content should produce some identical chunks
    let base_content = "The quick brown fox jumps over the lazy dog. ".repeat(1000);
    let shifted_content = format!("PREPENDED TEXT: {}", base_content);

    let base_chunks = split_cdc(&base_content, 100, 1000, 4000);
    let shifted_chunks = split_cdc(&shifted_content, 100, 1000, 4000);

    // Build sets of chunk contents
    let base_set: std::collections::HashSet<_> = base_chunks.iter().collect();
    let shifted_set: std::collections::HashSet<_> = shifted_chunks.iter().collect();

    let common_chunks = base_set.intersection(&shifted_set).count();

    // CDC should produce at least some identical chunks after resync
    assert!(
        common_chunks > 0,
        "CDC should produce some identical chunks for similar content"
    );
}

// ============================================================================
// Known Test Vectors (to be filled from TypeScript)
// ============================================================================

/// Test with known hash values from TypeScript implementation.
///
/// To generate these vectors, run in TypeScript:
/// ```typescript
/// const PRIME = 31;
/// const windowSize = 48;
/// let P_pow_w = 1;
/// for (let i = 0; i < windowSize - 1; i++) {
///     P_pow_w = Math.imul(P_pow_w, PRIME);
/// }
///
/// const input = new TextEncoder().encode("hello world this is a test");
/// let hash = 0;
/// const results = [];
/// for (let i = 0; i < input.length; i++) {
///     if (i >= windowSize) {
///         const oldByte = input[i - windowSize];
///         const oldByteTerm = Math.imul(oldByte, P_pow_w);
///         hash = (hash - oldByteTerm) | 0;
///         hash = Math.imul(hash, PRIME);
///         hash = (hash + input[i]) | 0;
///     } else {
///         hash = Math.imul(hash, PRIME);
///         hash = (hash + input[i]) | 0;
///     }
///     results.push([i, (hash >>> 0)]);
/// }
/// console.log(JSON.stringify(results));
/// ```
#[test]
#[ignore = "waiting for TypeScript test vectors"]
fn test_rolling_hash_matches_typescript() {
    // TODO: Once we have the TypeScript output, uncomment and verify
    // let expected = test_vectors::ROLLING_HASH_HELLO_WORLD;
    // ... compare with our implementation
}

/// Chunk IDs match the LiveSync plugin's for ASCII and non-ASCII text and
/// passphrases, so a piece this crate stores and the same piece stored by
/// the plugin share one chunk document.
#[test]
fn test_chunk_id_matches_typescript() {
    assert!(!test_vectors::CHUNK_ID_VECTORS.is_empty());
    for (content, passphrase, algorithm, expected_id) in test_vectors::CHUNK_ID_VECTORS {
        let pass = (!passphrase.is_empty()).then_some(*passphrase);
        let manager = HashManager::new(*algorithm, pass);
        assert_eq!(
            &manager.compute_chunk_id(content),
            expected_id,
            "chunk ID mismatch for {content:?} with {algorithm:?}, passphrase {passphrase:?}"
        );
    }
}

// ============================================================================
// Document ID (path2id) Compatibility Tests
// ============================================================================

/// Test that our obfuscated_doc_id matches Obsidian LiveSync's path2id_base.
///
/// Uses a test passphrase with pre-computed expected values.
/// The expected values were generated using Node.js:
///
/// ```javascript
/// const crypto = require('crypto');
/// const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
/// const passphrase = "test-passphrase-123";
/// const path = "Notes/My Document.md";
/// const hashed = sha256(passphrase);
/// const combined = `${hashed}:${path.toLowerCase()}`;
/// console.log(`f:${sha256(combined)}`);
/// ```
#[test]
fn test_obfuscated_doc_id_matches_obsidian() {
    let passphrase = "test-passphrase-123";

    // Test vectors generated with Node.js (matching Obsidian's algorithm)
    // Obsidian uses caseInsensitive=true, so paths are lowercased before hashing
    let test_cases = [
        (
            "Notes/My Document.md",
            "f:01bfbb95e0f9bc9f1e55f7b771d76574f08a9c17b8b382961057e4db13c72e6e",
        ),
        (
            "AI/TODO.md",
            "f:30656ab995f477fa4ae7afecbe3f2acf6647d1f513bbed49e796e2a907f16ea7",
        ),
        (
            "folder/Sub Folder/File.md",
            "f:eeb3f002aa0ff9efe314c764db9af4ad9aff788d3c299bdedf930214561e9729",
        ),
    ];

    for (path, expected) in test_cases {
        let computed = obfuscated_doc_id(passphrase, path);
        assert_eq!(
            computed, expected,
            "obfuscated_doc_id mismatch for path '{}'\nExpected: {}\nComputed: {}",
            path, expected, computed
        );
    }

    // Verify case insensitivity - uppercase path should produce same ID
    let lower = obfuscated_doc_id(passphrase, "Notes/My Document.md");
    let upper = obfuscated_doc_id(passphrase, "NOTES/MY DOCUMENT.MD");
    assert_eq!(lower, upper, "Should be case insensitive");
}

/// Test with real Obsidian vault data (requires LIVESYNC_TEST_PASSPHRASE env var).
#[test]
fn test_obfuscated_doc_id_real_vault() {
    let passphrase = match std::env::var("LIVESYNC_TEST_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            eprintln!("Skipping test: LIVESYNC_TEST_PASSPHRASE not set");
            return;
        }
    };

    // Real test case from Obsidian vault
    let path = "AI/Obsidian-created-TODOs.md";
    let expected_doc_id = "f:3fac9e23770b12d5f85b3f1182087f9c7fd51ecc3b615ada6c13460ce168bdd1";

    let computed_doc_id = obfuscated_doc_id(&passphrase, path);

    assert_eq!(
        computed_doc_id, expected_doc_id,
        "obfuscated_doc_id mismatch!\n\
         Path: {}\n\
         Expected (Obsidian): {}\n\
         Computed (Rust):     {}",
        path, expected_doc_id, computed_doc_id
    );
}
