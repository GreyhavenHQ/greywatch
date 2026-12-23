import Foundation
import Security

/// Generated passphrases: words from a 256-word list, 8 bits each from the
/// system CSPRNG.
enum Passphrase {
    static func generate(words: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: words)
        let rc = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed")
        return bytes.map { wordList[Int($0)] }.joined(separator: " ")
    }

    private static let wordList: [String] = [
        "acid", "acorn", "actor", "adobe", "agent", "aisle", "alarm", "album", "alien", "alley", "amber", "angel", "ankle", "apple", "arena", "armor",
        "arrow", "atlas", "attic", "audio", "avian", "awake", "bacon", "badge", "bagel", "baker", "bamboo", "banjo", "barn", "basil", "beach", "beard",
        "beaver", "bench", "berry", "bison", "blade", "blaze", "blend", "bloom", "board", "boost", "brick", "bridge", "broom", "brush", "buddy", "bugle",
        "bunny", "butter", "cabin", "cable", "cactus", "camel", "candle", "canoe", "canyon", "carbon", "cargo", "carpet", "castle", "cedar", "cello", "chalk",
        "chess", "chief", "chili", "cider", "cigar", "cliff", "clock", "cloud", "clover", "cobra", "cocoa", "comet", "coral", "cotton", "crane", "crown",
        "daisy", "dance", "delta", "denim", "depot", "desk", "diner", "diver", "dizzy", "dolphin", "donut", "dragon", "drama", "drift", "drum", "dune",
        "dust", "dwarf", "eagle", "earth", "easel", "ebony", "echo", "elbow", "elder", "ember", "emu", "engine", "envoy", "epic", "equal", "fable",
        "falcon", "fancy", "feast", "fence", "ferry", "fiddle", "field", "flame", "flask", "fleet", "flint", "flour", "flute", "foggy", "forest", "fossil",
        "fox", "frost", "fudge", "gadget", "galaxy", "garden", "gecko", "ghost", "giant", "ginger", "glacier", "globe", "glove", "goose", "gorilla", "grape",
        "gravel", "guitar", "hammer", "harbor", "hazel", "heron", "hobby", "honey", "hotel", "hound", "humble", "hyena", "igloo", "indigo", "inlet", "iris",
        "ivory", "jacket", "jaguar", "jelly", "jewel", "jungle", "kayak", "kernel", "kettle", "kiosk", "kitten", "koala", "ladder", "lagoon", "lantern", "laser",
        "lemon", "lever", "lilac", "lizard", "llama", "lobby", "locket", "lotus", "lunar", "magnet", "mango", "maple", "marble", "meadow", "melon", "mentor",
        "meteor", "mint", "mirror", "mocha", "monkey", "mosaic", "motor", "muffin", "mural", "napkin", "nectar", "nickel", "noble", "noodle", "north", "novel",
        "nugget", "oasis", "ocean", "olive", "onion", "opera", "orbit", "orchid", "otter", "oyster", "paddle", "panda", "pansy", "paper", "parrot", "pastel",
        "pearl", "pebble", "pencil", "pepper", "piano", "pickle", "pillow", "pirate", "pixel", "planet", "plaza", "poet", "polar", "pond", "poppy", "potato",
        "prism", "pumpkin", "puzzle", "quail", "quartz", "quilt", "rabbit", "radar", "radio", "raven", "rebel", "reef", "rhino", "ribbon", "river", "robin"
    ]
}
