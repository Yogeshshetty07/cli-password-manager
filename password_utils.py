"""
Password utilities: generation, entropy analysis, strength evaluation, and vault auditing.
"""

import secrets
import string
import math
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

# ── Visual strength bar constants ──────────────────────────────────────
STRENGTH_BARS = ['▱▱▱▱▱', '▰▱▱▱▱', '▰▰▱▱▱', '▰▰▰▱▱', '▰▰▰▰▰']

# ── Built-in word list for passphrase generation (~200 common words) ──
WORDLIST = [
    "abandon", "ability", "absorb", "account", "achieve", "acoustic", "action",
    "adapt", "advance", "advice", "afford", "agenda", "airport", "album",
    "alert", "ancient", "animal", "antenna", "arctic", "arena", "armor",
    "arrow", "artist", "autumn", "avenue", "balance", "bamboo", "banana",
    "banner", "barrel", "basket", "beacon", "blanket", "blaze", "blossom",
    "bonus", "breeze", "bridge", "bronze", "bubble", "buffalo", "cabin",
    "cactus", "camera", "campus", "candle", "canyon", "captain", "carbon",
    "carpet", "castle", "catalog", "cavern", "cedar", "celery", "chapter",
    "cherry", "chimney", "chrome", "cinnamon", "circuit", "cliff", "cluster",
    "cobalt", "coconut", "comet", "compass", "copper", "coral", "cotton",
    "cradle", "credit", "cricket", "crimson", "crystal", "curtain", "cypress",
    "dagger", "dancer", "dawn", "delta", "desert", "diamond", "dolphin",
    "dragon", "dream", "drifter", "eagle", "eclipse", "electron", "emerald",
    "empire", "enigma", "equator", "falcon", "feather", "fennel", "fiber",
    "firefox", "flame", "flicker", "forest", "fossil", "fountain", "fractal",
    "gadget", "galaxy", "garden", "garlic", "gazelle", "glacier", "glimpse",
    "granite", "gravity", "guitar", "hammer", "harbor", "harvest", "hawk",
    "horizon", "hunter", "hybrid", "iceberg", "impulse", "index", "infant",
    "ivory", "jacket", "jaguar", "jasmine", "journey", "jungle", "justice",
    "kayak", "kernel", "kingdom", "kite", "lantern", "lava", "legend",
    "lemon", "leopard", "liberty", "lunar", "magnet", "mango", "marble",
    "meadow", "melody", "meteor", "mirror", "monarch", "mosaic", "mustard",
    "nebula", "nectar", "nimble", "noble", "nucleus", "oasis", "obsidian",
    "octave", "olive", "onyx", "oracle", "orchid", "osprey", "oxygen",
    "paddle", "palace", "panther", "paper", "parrot", "patrol", "pebble",
    "pepper", "phoenix", "pillar", "planet", "plume", "polar", "portal",
    "prism", "pulse", "puzzle", "quartz", "rabbit", "radar", "rainbow",
    "raven", "reef", "rhythm", "riddle", "ripple", "rocket", "ruby",
    "safari", "salmon", "sandal", "sapphire", "scarlet", "shadow", "shelter",
    "sierra", "silver", "solar", "sparrow", "spider", "spiral", "storm",
    "summit", "sunset", "swift", "symbol", "temple", "thunder", "tiger",
    "timber", "topaz", "tornado", "tower", "trident", "trophy", "tulip",
    "tunnel", "turtle", "umbrella", "unicorn", "valley", "velvet", "venture",
    "violet", "vortex", "voyage", "walnut", "whisper", "willow", "winter",
    "wizard", "zenith", "zephyr",
]

# Characters to exclude in ambiguous mode
AMBIGUOUS_CHARS = set('O0lI1|')


def generate_password(
    length: int = 16,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    symbols: bool = True,
    exclude_ambiguous: bool = False,
    passphrase_mode: bool = False,
    word_count: int = 4,
    separator: str = "-"
) -> str:
    """
    Generate a cryptographically secure random password.

    Args:
        length: Password length (ignored in passphrase mode).
        uppercase: Include uppercase letters.
        lowercase: Include lowercase letters.
        digits: Include digit characters.
        symbols: Include special symbols.
        exclude_ambiguous: Remove visually ambiguous characters (O/0/l/1/I).
        passphrase_mode: If True, generate a diceware-style passphrase.
        word_count: Number of words in passphrase mode.
        separator: Separator for passphrase words.

    Returns:
        Generated password string.
    """
    if passphrase_mode:
        words = [secrets.choice(WORDLIST) for _ in range(word_count)]
        # Capitalize first letter of each word for readability
        words = [w.capitalize() for w in words]
        # Add a random digit and symbol for extra security
        passphrase = separator.join(words)
        passphrase += separator + str(secrets.randbelow(100))
        return passphrase

    # Build character pool
    pool = ""
    if uppercase:
        pool += string.ascii_uppercase
    if lowercase:
        pool += string.ascii_lowercase
    if digits:
        pool += string.digits
    if symbols:
        pool += "!@#$%^&*()_+-=[]{}|;:,.<>?"

    if not pool:
        pool = string.ascii_letters + string.digits

    if exclude_ambiguous:
        pool = ''.join(c for c in pool if c not in AMBIGUOUS_CHARS)

    length = max(length, 4)

    # Ensure at least one character from each selected category
    password_chars = []
    if uppercase:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = ''.join(c for c in chars if c not in AMBIGUOUS_CHARS)
        password_chars.append(secrets.choice(chars))
    if lowercase:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = ''.join(c for c in chars if c not in AMBIGUOUS_CHARS)
        password_chars.append(secrets.choice(chars))
    if digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = ''.join(c for c in chars if c not in AMBIGUOUS_CHARS)
        password_chars.append(secrets.choice(chars))
    if symbols:
        password_chars.append(secrets.choice("!@#$%^&*()_+-=[]{}|;:,.<>?"))

    # Fill remaining length
    remaining = length - len(password_chars)
    for _ in range(remaining):
        password_chars.append(secrets.choice(pool))

    # Shuffle to avoid predictable positions
    result = list(password_chars)
    # Fisher-Yates shuffle using secrets
    for i in range(len(result) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        result[i], result[j] = result[j], result[i]

    return ''.join(result)


def calculate_entropy(password: str) -> float:
    """
    Calculate password entropy in bits.

    Entropy = log2(pool_size) * length
    Pool size is determined by which character classes are present.

    Args:
        password: The password string to analyze.

    Returns:
        Entropy value in bits.
    """
    if not password:
        return 0.0

    pool_size = 0
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in string.punctuation + " " for c in password)

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 33

    if pool_size == 0:
        pool_size = 26  # fallback

    return math.log2(pool_size) * len(password)


def evaluate_strength(password: str) -> Dict[str, Any]:
    """
    Evaluate password strength and provide feedback.

    Returns:
        Dictionary with score (0-4), label, color, feedback list, and entropy.
    """
    entropy = calculate_entropy(password)
    feedback = []
    length = len(password)

    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in string.punctuation for c in password)

    if not has_upper:
        feedback.append("Add uppercase letters for more complexity")
    if not has_lower:
        feedback.append("Add lowercase letters for more complexity")
    if not has_digit:
        feedback.append("Add numbers to increase entropy")
    if not has_symbol:
        feedback.append("Add special characters (!@#$%^&*)")
    if length < 12:
        feedback.append("Use at least 12 characters for better security")
    if length < 8:
        feedback.append("⚠ Password is critically short (< 8 chars)")

    # Check for common patterns
    common_patterns = [
        "password", "123456", "qwerty", "abc123", "letmein",
        "admin", "welcome", "monkey", "master", "dragon"
    ]
    lower_pw = password.lower()
    for pattern in common_patterns:
        if pattern in lower_pw:
            feedback.append(f"Avoid common pattern: '{pattern}'")
            break

    # Check for sequential characters
    if any(password[i:i+3].isdigit() and
           int(password[i+1]) == int(password[i]) + 1 and
           int(password[i+2]) == int(password[i]) + 2
           for i in range(len(password) - 2)
           if password[i:i+3].isdigit()):
        feedback.append("Avoid sequential number patterns (e.g., 123)")

    # Score determination
    if entropy < 28:
        score, label, color = 0, "Very Weak", "red"
    elif entropy < 36:
        score, label, color = 1, "Weak", "bright_red"
    elif entropy < 60:
        score, label, color = 2, "Fair", "yellow"
    elif entropy < 80:
        score, label, color = 3, "Strong", "green"
    else:
        score, label, color = 4, "Fortress", "bright_green"

    if not feedback:
        feedback.append("✓ Excellent password composition!")

    return {
        "score": score,
        "label": label,
        "color": color,
        "feedback": feedback,
        "entropy": round(entropy, 1),
        "bar": STRENGTH_BARS[score]
    }


def audit_vault_passwords(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Audit all vault passwords for security weaknesses.

    Args:
        entries: List of vault entry dicts (must have 'password', 'title', 'updated_at').

    Returns:
        Audit report with weak, reused, old passwords and overall health.
    """
    if not entries:
        return {
            "total": 0,
            "weak": [],
            "reused": [],
            "old": [],
            "score_distribution": {0: 0, 1: 0, 2: 0, 3: 0, 4: 0},
            "overall_health": "No Entries"
        }

    weak = []
    old = []
    score_distribution = {0: 0, 1: 0, 2: 0, 3: 0, 4: 0}
    password_map: Dict[str, List[str]] = {}  # password -> list of titles
    now = datetime.now()

    for entry in entries:
        pw = entry.get("password", "")
        title = entry.get("title", "Unknown")
        updated = entry.get("updated_at", "")

        # Evaluate strength
        strength = evaluate_strength(pw)
        score_distribution[strength["score"]] += 1

        if strength["score"] <= 1:
            weak.append({
                "title": title,
                "score": strength["score"],
                "label": strength["label"],
                "entropy": strength["entropy"]
            })

        # Track reuse
        if pw not in password_map:
            password_map[pw] = []
        password_map[pw].append(title)

        # Check age
        if updated:
            try:
                updated_dt = datetime.fromisoformat(updated)
                age = now - updated_dt
                if age > timedelta(days=90):
                    old.append({
                        "title": title,
                        "age_days": age.days
                    })
            except (ValueError, TypeError):
                pass

    # Find reused passwords (groups with >1 entry)
    reused = []
    for pw, titles in password_map.items():
        if len(titles) > 1:
            reused.append({
                "titles": titles,
                "count": len(titles)
            })

    # Calculate overall health
    total = len(entries)
    critical_issues = len(weak) + len(reused)
    if total == 0:
        health = "No Entries"
    elif critical_issues == 0 and len(old) == 0:
        health = "Excellent"
    elif critical_issues == 0:
        health = "Good"
    elif critical_issues <= total * 0.25:
        health = "Fair"
    elif critical_issues <= total * 0.5:
        health = "Needs Improvement"
    else:
        health = "Critical"

    return {
        "total": total,
        "weak": weak,
        "reused": reused,
        "old": old,
        "score_distribution": score_distribution,
        "overall_health": health
    }
