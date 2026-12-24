use ring::rand::{SecureRandom, SystemRandom};

const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPERCASE_NO_AMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWERCASE_NO_AMBIGUOUS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_NO_AMBIGUOUS: &[u8] = b"23456789";
const SPECIAL: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

const WORDLIST: &[&str] = &[
    "anchor", "apricot", "arch", "arrow", "aspen", "atlas", "autumn", "badge",
    "bamboo", "basin", "beacon", "berry", "birch", "blade", "bloom", "breeze",
    "bridge", "brook", "brush", "cactus", "canyon", "canvas", "cedar", "chalk",
    "cherry", "citrus", "cliff", "cloud", "clover", "cobalt", "comet", "copper",
    "coral", "crane", "creek", "crest", "crown", "crystal", "cypress", "dagger",
    "daisy", "delta", "desert", "dolphin", "drift", "dune", "eagle", "ember",
    "emerald", "epoch", "fable", "falcon", "feather", "fern", "fjord", "flame",
    "flint", "flora", "forest", "fossil", "frost", "garden", "garnet", "geyser",
    "glacier", "glade", "grain", "granite", "grove", "harbor", "harvest", "hazel",
    "heath", "heron", "horizon", "ivory", "ivy", "jasper", "juniper", "kayak",
    "kelp", "kettle", "lagoon", "lantern", "larch", "laurel", "ledge", "lichen",
    "linen", "lotus", "lunar", "magnet", "maple", "marble", "marsh", "meadow",
    "melon", "mesa", "meteor", "mint", "mirror", "mist", "moss", "myrtle",
    "nectar", "needle", "nebula", "nickel", "nimbus", "north", "nutmeg", "oasis",
    "ocean", "ochre", "olive", "onyx", "opal", "orbit", "orchid", "oriole",
    "osprey", "otter", "palm", "panel", "pebble", "pepper", "petal", "pine",
    "planet", "plaza", "plume", "poplar", "portal", "prairie", "prism", "pulse",
    "quartz", "quill", "radar", "radius", "raven", "reed", "reef", "ridge",
    "ripple", "river", "robin", "rocket", "saffron", "sage", "sailor", "salmon",
    "sandal", "saturn", "scout", "sequoia", "shadow", "shell", "shiver", "sierra",
    "signal", "silver", "slate", "slope", "smoke", "solar", "sparrow", "spruce",
    "squall", "star", "stone", "storm", "stream", "summit", "sun", "swift",
    "temple", "thistle", "thorn", "thrush", "thunder", "timber", "topaz", "torch",
    "trail", "trench", "tropic", "tulip", "tundra", "tunnel", "umber", "valley",
    "vapor", "velvet", "verge", "vessel", "violet", "voyage", "walnut", "wave",
    "willow", "window", "winter", "wren", "yarrow", "zenith", "zephyr", "zinc",
];

/// Options controlling random password generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordGenOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: usize,
    pub min_special: usize,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: 1,
            min_special: 1,
            avoid_ambiguous: false,
        }
    }
}

/// Options controlling Diceware-style passphrase generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseGenOptions {
    pub num_words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseGenOptions {
    fn default() -> Self {
        Self {
            num_words: 4,
            separator: "-".to_string(),
            capitalize: false,
            include_number: false,
        }
    }
}

/// Strategy for offline username generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameGenOptions {
    PlusAddressedEmail { base_email: String },
    CatchAllEmail { domain: String },
    RandomWord { include_number: bool },
}

/// Generates a password honoring character-class and minimum-count constraints using a CSPRNG.
pub fn generate_password(opts: &PasswordGenOptions) -> String {
    let rng = SystemRandom::new();

    let upper = if opts.avoid_ambiguous {
        UPPERCASE_NO_AMBIGUOUS
    } else {
        UPPERCASE
    };
    let lower = if opts.avoid_ambiguous {
        LOWERCASE_NO_AMBIGUOUS
    } else {
        LOWERCASE
    };
    let digits = if opts.avoid_ambiguous {
        DIGITS_NO_AMBIGUOUS
    } else {
        DIGITS
    };

    let mut pool = Vec::new();
    let mut required = Vec::new();

    let num_required = if opts.numbers { opts.min_numbers } else { 0 };
    let spec_required = if opts.special { opts.min_special } else { 0 };

    if opts.uppercase {
        pool.extend_from_slice(upper);
        required.push(pick_byte(&rng, upper));
    }
    if opts.lowercase {
        pool.extend_from_slice(lower);
        required.push(pick_byte(&rng, lower));
    }
    if opts.numbers {
        pool.extend_from_slice(digits);
        let count = num_required.max(1);
        for _ in 0..count {
            required.push(pick_byte(&rng, digits));
        }
    }
    if opts.special {
        pool.extend_from_slice(SPECIAL);
        let count = spec_required.max(1);
        for _ in 0..count {
            required.push(pick_byte(&rng, SPECIAL));
        }
    }

    if pool.is_empty() {
        pool.extend_from_slice(lower);
    }

    let target_len = opts.length.max(required.len());
    let mut out = required;
    while out.len() < target_len {
        out.push(pick_byte(&rng, &pool));
    }
    shuffle(&rng, &mut out);

    // Truncate only when callers explicitly requested fewer chars than minimums summed.
    out.truncate(opts.length);
    String::from_utf8(out).expect("password alphabet is pure ASCII")
}

/// Generates a random passphrase drawn from the embedded clean wordlist.
pub fn generate_passphrase(opts: &PassphraseGenOptions) -> String {
    let rng = SystemRandom::new();
    let count = opts.num_words.max(1);
    let mut words = Vec::with_capacity(count);

    for _ in 0..count {
        let word = WORDLIST[random_index(&rng, WORDLIST.len())];
        if opts.capitalize {
            let mut chars = word.chars();
            let mut cap = String::with_capacity(word.len());
            if let Some(first) = chars.next() {
                cap.push(first.to_ascii_uppercase());
                cap.push_str(chars.as_str());
            }
            words.push(cap);
        } else {
            words.push(word.to_string());
        }
    }

    if opts.include_number {
        let idx = random_index(&rng, words.len());
        let num = random_index(&rng, 10);
        words[idx].push(char::from_digit(num as u32, 10).expect("0..10 is valid digit"));
    }

    words.join(&opts.separator)
}

/// Generates a privacy-friendly username offline.
pub fn generate_username(opts: &UsernameGenOptions) -> String {
    let rng = SystemRandom::new();
    match opts {
        UsernameGenOptions::PlusAddressedEmail { base_email } => {
            let tag = random_alnum_lower(&rng, 8);
            match base_email.trim().split_once('@') {
                Some((local, domain)) if !local.is_empty() && !domain.is_empty() => {
                    format!("{local}+{tag}@{domain}")
                }
                _ => format!("{tag}@example.com"),
            }
        }
        UsernameGenOptions::CatchAllEmail { domain } => {
            let word = WORDLIST[random_index(&rng, WORDLIST.len())];
            let suffix = random_index(&rng, 10_000);
            format!("{word}{suffix}@{}", domain.trim())
        }
        UsernameGenOptions::RandomWord { include_number } => {
            let mut word = WORDLIST[random_index(&rng, WORDLIST.len())].to_string();
            if *include_number {
                word.push_str(&format!("{:04}", random_index(&rng, 10_000)));
            }
            word
        }
    }
}

fn random_alnum_lower(rng: &SystemRandom, len: usize) -> String {
    const ALPH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let bytes: Vec<u8> = (0..len).map(|_| pick_byte(rng, ALPH)).collect();
    String::from_utf8(bytes).expect("alphabet is ASCII")
}

fn pick_byte(rng: &SystemRandom, alphabet: &[u8]) -> u8 {
    alphabet[random_index(rng, alphabet.len())]
}

/// Unbiased rejection-sampling index in `0..upper`.
fn random_index(rng: &SystemRandom, upper: usize) -> usize {
    assert!(upper > 0, "random_index upper bound must be positive");
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    let mut buf = [0u8; 8];
    loop {
        rng.fill(&mut buf).expect("OS CSPRNG unavailable");
        let val = u64::from_le_bytes(buf);
        if val < zone {
            return (val % upper_u64) as usize;
        }
    }
}

fn shuffle(rng: &SystemRandom, slice: &mut [u8]) {
    if slice.len() <= 1 {
        return;
    }
    for i in (1..slice.len()).rev() {
        let j = random_index(rng, i + 1);
        slice.swap(i, j);
    }
}
