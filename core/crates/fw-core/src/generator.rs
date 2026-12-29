use ring::rand::{SecureRandom, SystemRandom};

const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPERCASE_NO_AMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWERCASE_NO_AMBIGUOUS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_NO_AMBIGUOUS: &[u8] = b"23456789";
const SPECIAL: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?";

pub const WORDLIST: &[&str] = &[
    "abacus", "abide", "aboard", "abroad", "absurd", "access", "accuse", "across", "active",
    "adamant", "admire", "adopt", "adult", "aerial", "affirm", "afloat", "agency", "agile",
    "agree", "airing", "alarm", "alert", "alien", "alive", "allot", "ally", "aloft", "aloof",
    "altar", "amaze", "amend", "amity", "amplify", "anchor", "angle", "animal", "annex", "anode",
    "antic", "anywise", "aphid", "appeal", "apple", "arbor", "arch", "ardent", "argyle", "armor",
    "around", "arrive", "artful", "ascent", "aspect", "aster", "astray", "atom", "atrium",
    "attain", "attune", "august", "aurora", "avail", "avenue", "avian", "await", "aware",
    "awesome", "awoke", "axis", "baboon", "bacon", "baffle", "bail", "bakery", "baleen", "ballet",
    "banana", "bandit", "bank", "baobab", "bard", "barge", "baron", "barrow", "basalt", "basket",
    "batter", "bayou", "beaded", "beam", "bear", "beaten", "beaver", "beckon", "bedpan", "beefy",
    "beet", "beggar", "behave", "behold", "belch", "believe", "belle", "below", "bench", "bengal",
    "beret", "berry", "beset", "bestow", "better", "beyond", "bidet", "bikini", "billow", "bingo",
    "birdie", "bisque", "bivalve", "blanch", "blanket", "blather", "bleak", "blend", "blink",
    "blister", "bloat", "blonde", "blossom", "blow", "blubber", "bluest", "blunder", "blurry",
    "boast", "bobbin", "boggle", "boiled", "bolder", "bonanza", "bondage", "bonsai", "book",
    "boost", "booty", "boreal", "borrow", "boss", "both", "bottom", "bounce", "bouquet", "bower",
    "bowtie", "boycott", "bracket", "bragger", "brake", "branch", "bravely", "brawny", "breach",
    "break", "breath", "breezy", "briar", "bride", "brief", "bright", "brisket", "broad", "broke",
    "brooch", "broom", "browbeat", "brunch", "bubble", "buckeye", "budget", "buggy", "builder",
    "bulk", "bullet", "bulrush", "bumpkin", "bundle", "bunker", "buoyed", "bureau", "burlap",
    "burnish", "burro", "burst", "bushel", "busy", "buxom", "buzzer", "byte", "cabbage", "cacao",
    "cackle", "cadence", "cage", "cake", "calico", "calm", "calypso", "camel", "camphor", "candle",
    "cane", "canner", "canoe", "canter", "cape", "capon", "captive", "caramel", "caraway", "card",
    "career", "carib", "carmine", "carom", "carpet", "cartel", "carver", "cash", "cast", "casual",
    "cater", "catsup", "causal", "caution", "cavern", "cedar", "cell", "censor", "central",
    "certain", "chair", "chalky", "chamois", "change", "chapel", "charade", "charity", "chase",
    "chat", "cheat", "cheek", "cheerful", "cheetah", "cherub", "chestnut", "chewy", "chief",
    "chill", "chimney", "chintz", "chirpy", "chive", "choose", "chord", "chosen", "chuck",
    "chunky", "chutney", "cilia", "cinema", "circlet", "citadel", "citrus", "civic", "claim",
    "clamp", "clap", "clarinet", "clasp", "claw", "cleat", "clench", "clerk", "client", "climb",
    "cling", "clip", "clock", "clone", "cloth", "cloudy", "cluck", "clunker", "coach", "coaster",
    "cobra", "cockpit", "cocoon", "codger", "cogent", "cohort", "coinage", "cold", "college",
    "colony", "coltish", "combat", "comedy", "comfort", "comma", "commit", "compact", "compel",
    "compose", "compute", "conceal", "concern", "concise", "condense", "conduit", "confess",
    "confirm", "congeal", "conifer", "conquer", "consign", "consort", "consult", "contend",
    "context", "contract", "convent", "convert", "convict", "cookie", "coolness", "cope", "cord",
    "corella", "corker", "corolla", "corrode", "corvette", "cost", "costume", "cotton", "could",
    "counsel", "country", "coupon", "course", "covert", "cowhide", "cowpoke", "crab", "cradle",
    "crag", "cramp", "cranny", "crater", "craven", "craze", "creaky", "crease", "creed", "creepy",
    "cress", "cricket", "crimson", "crisp", "croak", "croft", "crop", "cross", "crow", "crown",
    "crumble", "crupper", "crust", "crying", "cubby", "cuckoo", "cuff", "cult", "cumulus",
    "cupola", "curb", "curfew", "curlew", "current", "curtly", "custom", "cutoff", "cuttle",
    "cygnet", "cynic", "dagger", "dairy", "dally", "dame", "dander", "danger", "dapple", "darken",
    "darnel", "dash", "date", "daughter", "daybreak", "dazzle", "deal", "dean", "debater", "debug",
    "decaf", "decide", "declaim", "decode", "deduct", "deep", "deeply", "defect", "define",
    "deftly", "deity", "deli", "demean", "denim", "dent", "deny", "deploy", "depot", "derive",
    "descent", "desire", "desktop", "detail", "deter", "devour", "dhole", "dialer", "diary",
    "dictum", "diet", "digger", "diktat", "dime", "dine", "dingy", "diorama", "dirk", "discord",
    "disdain", "disk", "display", "dissect", "distant", "dither", "dive", "divert", "divot",
    "dobbing", "docker", "dodge", "dogear", "doggy", "dollop", "dome", "donkey", "doorway",
    "dorado", "dosage", "dote", "doughty", "dovelet", "down", "downturn", "doze", "draft",
    "dragon", "dram", "drawer", "dray", "dredge", "drew", "drifter", "drinker", "drivel", "drool",
    "droplet", "drupe", "dryly", "dubber", "dude", "duel", "dukedom", "dummy", "dumpling",
    "dungeon", "duplex", "duskier", "dustbin", "dutiable", "dwarf", "dwindle", "dynasty", "eagle",
    "earl", "earmuff", "earring", "earwig", "easily", "easy", "eating", "eclipse", "economy",
    "eddy", "edict", "editor", "effect", "eggplant", "eider", "eighty", "elastic", "elder",
    "element", "elicit", "elixir", "else", "embrace", "emerge", "emir", "emperor", "empower",
    "enable", "encase", "encrust", "endless", "endure", "enforce", "engrave", "enjoin", "enlist",
    "enough", "ensign", "enter", "entity", "entwine", "enzyme", "epistle", "equate", "equity",
    "ermined", "erupt", "escort", "estate", "etched", "eulogy", "even", "evermore", "evoke",
    "exalt", "excel", "excite", "exert", "exit", "expand", "expert", "explore", "expose", "extend",
    "extra", "extrude", "eyeball", "eyelet", "eyesore", "facade", "facile", "factor", "fade",
    "failing", "fairly", "faithful", "fallen", "falsetto", "family", "fangless", "fanny", "farce",
    "farina", "farmland", "fascine", "fasten", "fate", "fathom", "faucet", "favor", "faxing",
    "fearful", "feat", "febrile", "feeder", "feet", "fell", "female", "fend", "ferment", "ferry",
    "fervor", "fetch", "fewest", "fiber", "fickle", "fief", "fiery", "fifteen", "figure", "filch",
    "filet", "filler", "film", "finale", "find", "finely", "finger", "finned", "firewall",
    "firmly", "fisher", "fist", "fistula", "five", "flaccid", "flagon", "flaky", "flaming",
    "flank", "flare", "flask", "flatfish", "flavored", "flaying", "flee", "flesh", "flex",
    "flight", "flinch", "flinty", "flirt", "float", "floor", "floret", "flounder", "flout",
    "flowery", "fluid", "flummox", "flush", "flux", "flyer", "foaling", "foci", "foible", "fold",
    "folk", "fond", "fondue", "foodie", "footage", "footnote", "forage", "force", "fore",
    "foredeck", "forehead", "foremost", "foretell", "forge", "forget", "fork", "formal", "formula",
    "fortify", "forum", "foster", "foundry", "fourfold", "fovea", "foxtail", "fragile", "frail",
    "frank", "frayed", "freedom", "freight", "frequent", "freshet", "friar", "fridge", "frigate",
    "frippery", "fritter", "frolic", "frontier", "froth", "frowzy", "fruity", "fueler", "fulfill",
    "fully", "funder", "funnel", "furl", "furnace", "furry", "fusee", "fusion", "futile", "gable",
    "gage", "gain", "gait", "galaxy", "galena", "galley", "galore", "gamble", "gaming", "ganja",
    "gape", "garbage", "gardenia", "garland", "garnet", "garrison", "gasbag", "gastric", "gateway",
    "gauge", "gauzy", "gavotte", "gayety", "gazette", "gearing", "gelatin", "gene", "generous",
    "genial", "gent", "gentry", "geometry", "geyser", "ghost", "gibbet", "gift", "giggly",
    "gilded", "gilt", "gimmick", "ginkgo", "girdle", "girted", "giver", "glad", "gladly", "gland",
    "glazier", "glee", "glenwood", "glimmer", "glisten", "glitz", "global", "glom", "glorious",
    "glove", "glowed", "glucose", "glumly", "gnarled", "gnawed", "goat", "goiter", "golf", "gone",
    "goober", "goodly", "gopher", "gorilla", "gospel", "gouge", "gourmet", "gown", "grackle",
    "grade", "graduate", "grain", "grammar", "grand", "granite", "grant", "grasp", "gratin",
    "grave", "gravy", "greasy", "greatly", "greedy", "grenade", "grid", "grieve", "grimace",
    "grin", "grizzled", "groggy", "groovy", "grouchy", "grouse", "grovel", "growth", "grumble",
    "grunt", "guardian", "guest", "guide", "guilt", "guitar", "gulf", "gully", "guppy", "guru",
    "gust", "gutter", "gypsum", "habanero", "hackle", "haggard", "hail", "hairnet", "halcyon",
    "halfway", "halloo", "halo", "halter", "hamlet", "hamper", "handbag", "handle", "handout",
    "handsome", "hangar", "hangout", "hanker", "happy", "hard", "hardly", "hardwood", "harem",
    "harmless", "harper", "harrier", "hart", "hasp", "hasty", "hatchway", "haughty", "hauler",
    "have", "hayfield", "hayseed", "hazel", "headachy", "heading", "headlong", "headway", "healer",
    "healthy", "hearing", "hearten", "hearty", "heating", "heavenly", "heavy", "hedge", "heed",
    "heel", "height", "heirloom", "helix", "help", "helpless", "hempseed", "henpeck", "herbal",
    "herdman", "hereof", "heritage", "herself", "hewn", "heyday", "hibiscus", "hideous",
    "highball", "highland", "hijack", "hiking", "hilltop", "hinge", "hinton", "hippo", "hirsute",
    "hitcher", "hoarder", "hobnail", "hocus", "hoeing", "hoist", "holder", "hole", "holler",
    "holster", "hombre", "homely", "homeward", "hominy", "honey", "hoodoo", "hooligan", "hoosier",
    "hopper", "horizon", "horsefly", "hosepipe", "host", "hostile", "hotcake", "hotfoot",
    "hotness", "hotrod", "hour", "howitzer", "hubbub", "hued", "hugger", "hulking", "human",
    "humbly", "humidity", "humorous", "hundred", "hunkered", "hunting", "hurried", "hurtle",
    "huskily", "hustler", "hybrid", "hydrate", "hymn", "hype", "hypnosis", "ibis", "icicle",
    "iconic", "ideally", "idiom", "idler", "idolize", "igloo", "ignoble", "illume", "imagery",
    "imbibe", "immerse", "immune", "impact", "impaste", "impel", "impetus", "impolite", "impostor",
    "imprint", "impudent", "inborn", "incense", "include", "increase", "indeed", "indicate",
    "indoor", "induct", "inert", "inferno", "infinity", "inflect", "influx", "informal", "ingrate",
    "inhale", "inhibit", "inject", "inland", "inmost", "innocent", "input", "inquiry", "insect",
    "inshore", "insight", "insolent", "install", "instead", "insure", "integer", "intense",
    "interim", "intern", "intimacy", "intone", "intro", "inure", "inverse", "invite", "inward",
    "irate", "iron", "ironwork", "irritate", "islet", "isopod", "italic", "iterate", "jackal",
    "jacuzzi", "jalopy", "jangle", "jasmine", "jauntily", "javelin", "jazz", "jelly", "jerboa",
    "jester", "jetty", "jewelry", "jiffy", "jingo", "jockey", "jocund", "join", "joiner", "joke",
    "jostle", "joust", "joyous", "judge", "judo", "juice", "julienne", "jump", "junction",
    "juniper", "juror", "justice", "juvenile", "kangaroo", "karat", "kazan", "keen", "keepsake",
    "kennel", "kernel", "kettle", "keypad", "keyword", "kibosh", "kickoff", "kidney", "kilobyte",
    "kimono", "kinetic", "kingdom", "kiosk", "kismet", "kite", "knapsack", "kneecap", "knew",
    "knit", "knobby", "knot", "knowing", "kobold", "kraken", "kumquat", "labor", "laburnum",
    "lactate", "lactose", "laddie", "ladybird", "lagoon", "laird", "lambkin", "laminate",
    "lamprey", "landfall", "landlord", "languid", "lanyard", "laptop", "lardy", "lark", "larval",
    "laser", "lastly", "lateen", "lateral", "lather", "latitude", "laurel", "lavish", "lawmaker",
    "lawyer", "layman", "laziness", "leader", "league", "lean", "leap", "leather", "lecture",
    "leech", "left", "legate", "legend", "leisure", "lemur", "length", "lenity", "leonine",
    "lesion", "lessor", "lethargy", "levee", "leverage", "levity", "liaison", "liberate",
    "library", "licorice", "lief", "life", "lifeline", "ligament", "lighted", "lightly", "likely",
    "lilac", "lily", "lime", "limit", "limpid", "line", "linen", "lingerie", "liniment", "linkage",
    "linoleum", "lion", "lipstick", "liquid", "listen", "listless", "literal", "litigate",
    "liturgy", "lively", "livid", "llama", "loading", "loamy", "loathe", "lobbing", "local",
    "locally", "lock", "lockout", "lodger", "loftily", "logic", "logo", "lollypop", "loner",
    "longboat", "longish", "loom", "looper", "loosen", "lopsided", "lordly", "lorn", "loss",
    "lottery", "loudest", "lovable", "lovelorn", "loving", "lowering", "loyal", "lozenge",
    "lucidity", "lucky", "luggage", "lumber", "lummox", "lunacy", "lunchbox", "lunger", "lurch",
    "lute", "luxury", "lymph", "lyric", "macadam", "macaw", "mackerel", "madden", "madhouse",
    "madrigal", "mage", "magic", "magnate", "magnific", "mahjong", "mail", "mailer", "main",
    "majesty", "make", "male", "malt", "mamba", "mammoth", "mandate", "mane", "manful", "mangrove",
    "manicure", "manikin", "manor", "mansion", "mantle", "mapper", "marathon", "marble",
    "marigold", "marinate", "maritime", "marksman", "marmoset", "marquee", "marrow", "marshal",
    "martial", "mascot", "mask", "masque", "matador", "material", "math", "matt", "mature",
    "maudlin", "maximum", "mayhem", "mazy", "meal", "meaning", "measure", "meatus", "meddle",
    "medial", "medical", "mediocre", "medlar", "meekness", "meeting", "megawatt", "mellow",
    "melon", "melted", "memo", "mend", "meniscus", "menthol", "menu", "merchant", "mere", "merino",
    "merry", "mess", "messy", "metallic", "metier", "miasma", "micron", "middling", "midi",
    "midnight", "midway", "might", "mignon", "mike", "mile", "militant", "milkmaid", "mill",
    "million", "mimetic", "minaret", "mindful", "mingle", "minim", "minimum", "minnow", "minster",
    "minty", "minx", "mire", "mirthful", "miscount", "misfit", "misjudge", "misname", "misquote",
    "miss", "missive", "misstate", "mister", "mite", "mitten", "mixture", "mobile", "mobster",
    "mode", "modern", "modify", "module", "moisture", "moldable", "mole", "mollify", "molten",
    "monarch", "money", "mongoose", "monk", "monocle", "monogram", "monorail", "montage",
    "monument", "moodily", "moonglow", "moor", "moose", "mordant", "moribund", "morpheme",
    "mortar", "mosaic", "moss", "mostly", "mothball", "motion", "motorize", "motto", "mountain",
    "mouse", "much", "muse", "mustache", "musty", "mutate", "mutineer", "mutual", "myna",
    "myrmidon", "mystic", "mythic", "naiad", "naivety", "nameless", "nanny", "nappy", "narrate",
    "national", "natter", "naught", "naval", "navigate", "near", "neatness", "neckband", "necktie",
    "needle", "negate", "neighbor", "neophyte", "nerdish", "nervous", "nether", "neural",
    "neutral", "newly", "newsreel", "next", "nicety", "nickel", "niece", "nihilism", "nine",
    "ninety", "nipper", "nitrate", "nitwit", "noddle", "noggin", "noisy", "nominal", "none",
    "noon", "normalcy", "nose", "nosegay", "notary", "note", "nothing", "nougat", "nova",
    "noxious", "nubile", "nudge", "nuke", "numbness", "numerous", "nuptial", "nutcase", "nutrient",
    "nylon", "oakum", "oasis", "oatmeal", "obey", "obligate", "oblivion", "oboist", "observer",
    "obsolete", "obtuse", "obvious", "occult", "ocean", "ochre", "octave", "ocular", "oddity",
    "odorless", "offbeat", "offering", "official", "often", "ointment", "okra", "olive", "omen",
    "omnibus", "onion", "only", "onward", "opaque", "openly", "operand", "opiate", "opponent",
    "optic", "option", "oracle", "oration", "orca", "ordain", "orderly", "oregano", "organism",
    "orient", "origin", "orison", "orphan", "osmosis", "ostrich", "ottoman", "outage", "outbreak",
    "outcry", "outer", "outfox", "outhouse", "outline", "output", "outright", "outsider",
    "outsmart", "outweigh", "ovate", "ovenbird", "overarm", "overcoat", "overdose", "overgrow",
    "overhear", "overlap", "overlook", "overrate", "oversee", "overstep", "overturn", "ovoid",
    "owlet", "oxidant", "oxygen", "pace", "pacify", "packer", "pact", "padre", "pageant", "pair",
    "palate", "pale", "palfrey", "palliate", "palm", "palpable", "pamphlet", "pancake", "pandemic",
    "panel", "panic", "panorama", "pantry", "papaya", "paprika", "parade", "paraffin", "parallel",
    "parcel", "pare", "parish", "parkway", "parody", "parquet", "parsnip", "partake", "parting",
    "party", "past", "pastern", "pastor", "patch", "patent", "pathos", "patient", "patois",
    "patty", "pause", "pavilion", "payday", "payroll", "peacock", "peal", "pearl", "peasant",
    "pebbly", "pecking", "pedantic", "pediment", "peel", "peevish", "pelican", "pellicle",
    "pelvis", "penance", "pending", "pennance", "pensive", "peony", "perceive", "perfect",
    "peridot", "perjury", "permeate", "peroxide", "persona", "perturb", "peso", "petard", "petrel",
    "petulant", "phantasm", "pharynx", "phenom", "phlox", "phonic", "photon", "pianist", "piccolo",
    "pickerel", "pickup", "piebald", "pier", "pigeon", "pigmy", "pigtail", "pilaster", "pilgrim",
    "pillar", "pillow", "pinata", "pine", "pinhole", "pinky", "pinochle", "pintle", "pioneer",
    "pipeline", "pippin", "piranha", "piston", "piteous", "pitiful", "pitted", "pixie", "placate",
    "placenta", "plaice", "plan", "planet", "planner", "plash", "plastic", "platelet", "platoon",
    "play", "playpen", "plea", "please", "plebeian", "plenum", "plight", "plodder", "plow",
    "plucky", "plumage", "plume", "plunder", "plunk", "plywood", "pocket", "poem", "poetry",
    "point", "poke", "polarize", "polemic", "polite", "poll", "polo", "polyp", "pompano", "pond",
    "pony", "pool", "poplin", "popular", "pore", "porridge", "portal", "porthole", "portly",
    "pose", "positive", "possum", "postal", "postpone", "potable", "potato", "pothole", "potsherd",
    "pottery", "pounce", "poverty", "power", "praise", "prank", "prawn", "preacher", "precept",
    "precise", "predict", "prefer", "preheat", "premise", "prep", "presage", "preside", "prestige",
    "pretense", "prevail", "previous", "pride", "primal", "prime", "primrose", "printer", "priory",
    "prisoner", "privy", "probate", "proceed", "procure", "produce", "profane", "profit",
    "progeny", "prohibit", "prolific", "prolong", "promote", "pronoun", "prop", "property",
    "propound", "prose", "protect", "protocol", "proud", "provide", "prow", "proxy", "prurient",
    "psychic", "puberty", "puck", "puddle", "puerile", "puffin", "pull", "pulley", "pulpit",
    "pumice", "pumpkin", "puncture", "punster", "puppet", "purdah", "purify", "purloin", "purpose",
    "pursuit", "putrefy", "putter", "pylon", "python", "quadrate", "quail", "quaker", "qualm",
    "quarrel", "quarter", "quasar", "quay", "quell", "quest", "quick", "quill", "quinine", "quirk",
    "quit", "quiver", "quoit", "quote", "rabbi", "race", "rack", "radial", "radiator", "radish",
    "radix", "rafter", "ragout", "raider", "railroad", "rain", "raindrop", "rake", "ramble",
    "ramp", "ramrod", "rancor", "randy", "rank", "ransom", "rapier", "rapport", "rarefy", "rasher",
    "rating", "rational", "rattler", "ravine", "rayon", "react", "reader", "real", "reality",
    "realty", "reap", "rear", "rebate", "rebuff", "rebut", "recast", "receive", "recharge",
    "reckless", "recline", "recorder", "recreate", "recusant", "redcap", "redeem", "redouble",
    "redress", "reed", "reel", "reenter", "refine", "reflect", "reform", "refuge", "refuse",
    "regal", "regatta", "regime", "region", "regress", "regulate", "rein", "relate", "relax",
    "relegate", "reliance", "relieve", "relive", "remake", "remedy", "remiss", "remote", "renal",
    "render", "rennet", "renown", "reorder", "repay", "replace", "replica", "repress", "reprisal",
    "reproof", "repulse", "requiem", "reroute", "research", "resent", "resettle", "resign",
    "resolve", "resound", "respite", "rest", "restive", "restrict", "resurge", "retake", "retinue",
    "retouch", "retreat", "retroact", "reunite", "revel", "revere", "reverse", "revise", "revoke",
    "rewind", "rewrite", "rhizome", "rhyme", "ribbon", "rick", "ricochet", "rider", "riding",
    "rigging", "rigid", "rinse", "ripen", "riprap", "risky", "ritual", "river", "road", "roam",
    "roast", "robot", "rocker", "rococo", "roebuck", "roll", "romance", "rook", "room", "roomy",
    "rooter", "ropy", "roseate", "rosette", "rosy", "rotation", "rotunda", "rough", "roulette",
    "roup", "routine", "rowboat", "royal", "rubbery", "rubicund", "rucksack", "rudiment",
    "ruffian", "rugose", "ruler", "ruminate", "rundlet", "runner", "rupee", "rustic", "rutabaga",
    "ryebread", "sage", "sail", "sale", "sane", "sash", "scan", "seas", "seed", "seen", "sell",
    "sent", "shin", "show", "sift", "silk", "sire", "skeg", "skip", "slat", "slim", "slot", "snow",
    "soap", "soft", "solo", "song", "sort", "span", "spec", "spry", "step", "suit", "surf", "sway",
    "tack", "tail", "talk", "tang", "task", "team", "teen", "tend", "test", "that", "them", "this",
    "tide", "tier", "time", "tire", "tofu", "tool", "tram", "tree", "trip", "truck", "tube",
    "tune", "twin", "upon", "vain", "vary", "veil", "vest", "vine", "volt", "wait", "wall", "ward",
    "wary", "watt", "waxy", "well", "what", "whom", "wild", "wine", "wipe", "wish", "wolf", "word",
    "wrap", "yarn", "yeti", "yule", "zest", "zine",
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

const MAX_PASSWORD_LEN: usize = 4096;
const MAX_PASSPHRASE_WORDS: usize = 256;

/// Generates a password honoring character-class and minimum-count constraints using a CSPRNG.
pub fn generate_password(opts: &PasswordGenOptions) -> String {
    let rng = SystemRandom::new();
    let capped_len = opts.length.min(MAX_PASSWORD_LEN);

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

    let num_required = if opts.numbers {
        opts.min_numbers.min(capped_len)
    } else {
        0
    };
    let spec_required = if opts.special {
        opts.min_special.min(capped_len)
    } else {
        0
    };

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
        for _ in 0..num_required {
            required.push(pick_byte(&rng, digits));
        }
    }
    if opts.special {
        pool.extend_from_slice(SPECIAL);
        for _ in 0..spec_required {
            required.push(pick_byte(&rng, SPECIAL));
        }
    }

    if pool.is_empty() {
        pool.extend_from_slice(lower);
    }

    let target_len = capped_len.max(required.len());
    let mut out = required;
    while out.len() < target_len {
        out.push(pick_byte(&rng, &pool));
    }
    shuffle(&rng, &mut out);

    // Truncate only when callers explicitly requested fewer chars than minimums summed.
    out.truncate(capped_len);
    String::from_utf8(out).unwrap_or_default()
}

/// Generates a random passphrase drawn from the embedded clean wordlist.
pub fn generate_passphrase(opts: &PassphraseGenOptions) -> String {
    let rng = SystemRandom::new();
    let count = opts.num_words.clamp(1, MAX_PASSPHRASE_WORDS);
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
        words[idx].push(char::from_digit(num as u32, 10).unwrap_or('0'));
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
    String::from_utf8(bytes).unwrap_or_default()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_password_honors_zero_mins_and_length_cap() {
        let pw = generate_password(&PasswordGenOptions {
            length: 12,
            uppercase: false,
            lowercase: false,
            numbers: true,
            special: false,
            min_numbers: 0,
            min_special: 0,
            avoid_ambiguous: false,
        });
        assert_eq!(pw.len(), 12);
        assert!(pw.bytes().all(|b| b.is_ascii_digit()));

        let capped = generate_password(&PasswordGenOptions {
            length: MAX_PASSWORD_LEN + 500,
            uppercase: true,
            lowercase: true,
            numbers: true,
            special: true,
            min_numbers: usize::MAX,
            min_special: usize::MAX,
            avoid_ambiguous: false,
        });
        assert_eq!(capped.len(), MAX_PASSWORD_LEN);
    }
}
