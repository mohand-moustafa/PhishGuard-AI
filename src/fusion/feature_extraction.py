
import math
import re
import string
from urllib.parse import urlsplit

import numpy as np
import pandas as pd

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import whois
    WHOIS_AVAILABLE = True
except ImportError:
    WHOIS_AVAILABLE = False


BRANDS = [
    "paypal", "google", "apple", "microsoft", "amazon",
    "facebook", "instagram", "netflix", "whatsapp",
    "linkedin", "dropbox", "adobe", "docusign", "chase",
    "wellsfargo", "bankofamerica", "citibank", "hsbc",
    "dhl", "fedex", "usps", "outlook", "office365",
    "onedrive", "binance", "coinbase", "metamask",
    "steam", "ebay", "yahoo"
]

SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "qrco.de", "q-r.to", "l.ead.me",
    "t.ly", "rb.gy", "tiny.cc", "bl.ink", "v.gd",
    "lnkd.in", "s.id", "qr.codes", "forms.gle"
}

FREE_HOSTING = {
    "docs.google.com", "sites.google.com", "drive.google.com",
    "wixsite.com", "weebly.com", "blogspot.com", "github.io",
    "gitlab.io", "firebaseapp.com", "web.app", "netlify.app",
    "pages.dev", "vercel.app", "herokuapp.com",
    "000webhostapp.com", "notion.site", "express.adobe.com",
    "dropbox.com", "canva.com", "sharepoint.com", "typeform.com",
    "webflow.io", "glitch.me", "repl.co", "wordpress.com",
    "myshopify.com", "azurewebsites.net", "cloudfront.net",
    "s3.amazonaws.com", "storage.googleapis.com", "linktr.ee",
    "carrd.co", "godaddysites.com", "square.site",
    "jimdofree.com", "mystrikingly.com", "yolasite.com"
}

RISKY_TLDS = {
    "xyz", "top", "shop", "cyou", "icu", "buzz", "click",
    "link", "live", "online", "site", "store", "tk", "ml",
    "ga", "cf", "gq", "cfd", "sbs", "rest", "monster",
    "bond", "lol", "vip", "work", "support", "win", "loan",
    "men", "date", "racing", "review", "stream", "download",
    "zip", "mov"
}

RISKY_EXT = {
    "php", "asp", "aspx", "jsp", "exe", "apk",
    "zip", "scr", "js", "cgi"
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "secure", "verify", "account",
    "update", "confirm", "banking", "wallet", "password",
    "support", "billing", "unlock", "suspend", "alert",
    "webmail", "recovery", "authentication", "payment"
]

REDIRECT_PARAMS = {
    "url", "redirect", "redirect_url", "return",
    "return_url", "next", "continue", "target",
    "dest", "destination"
}

SECOND_LEVEL_LABELS = {
    "co", "com", "org", "net", "gov", "edu",
    "ac", "or", "ne", "go", "mil", "gob", "nom"
}

VOWELS = set("aeiou")
IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


def safe_parse(url):
    value = str(url).strip()

    if "://" not in value:
        value = "http://" + value

    return urlsplit(value)


def get_host(url):
    parsed = safe_parse(url)
    host = parsed.hostname or ""
    return host.lower()


def split_host(host):
    labels = host.split(".")

    if len(labels) < 2:
        return "", host, ""

    k = 1

    if (
        len(labels) >= 3
        and len(labels[-1]) == 2
        and labels[-2] in SECOND_LEVEL_LABELS
    ):
        k = 2

    suffix = ".".join(labels[-k:])
    sld = labels[-k - 1]
    sub = ".".join(labels[:-k - 1])

    return sub, sld, suffix


def shannon(value):
    if not value:
        return 0.0

    counts = {}

    for char in value:
        counts[char] = counts.get(char, 0) + 1

    length = len(value)

    return round(
        -sum(
            (count / length) * math.log2(count / length)
            for count in counts.values()
        ),
        4
    )


def parse_ctx(url):
    value = str(url).strip()
    parsed = safe_parse(value)
    host = get_host(value)

    is_ip = (
        bool(IP_RE.match(host))
        or ":" in host
        or bool(re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host))
    )

    if is_ip:
        sub, sld, suffix = "", host, ""
    else:
        sub, sld, suffix = split_host(host)

    return {
        "url": value,
        "p": parsed,
        "host": host,
        "sub": sub,
        "sld": sld,
        "suffix": suffix,
        "is_ip": is_ip
    }


# --------------------------------------------------
# Original dataset features
# --------------------------------------------------

def get_domain_age(host):
    if not WHOIS_AVAILABLE or not host:
        return np.nan

    try:
        result = whois.whois(host)
        creation_date = result.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date is None:
            return np.nan

        from datetime import datetime, timezone

        if creation_date.tzinfo is None:
            creation_date = creation_date.replace(
                tzinfo=timezone.utc
            )

        age = datetime.now(timezone.utc) - creation_date

        return max(age.days, 0)

    except Exception:
        return np.nan


def get_dns_features(host):
    result = {
        "dns_resolvable": np.nan,
        "num_ips": np.nan,
        "ttl": np.nan,
        "num_name_servers": np.nan
    }

    if not DNS_AVAILABLE or not host:
        return result

    try:
        resolver = dns.resolver.Resolver()
        ips = set()
        ttls = []

        for record_type in ["A", "AAAA"]:
            try:
                answers = resolver.resolve(
                    host, record_type, lifetime=3
                )

                for answer in answers:
                    ips.add(str(answer))
                    ttls.append(answers.rrset.ttl)

            except Exception:
                pass

        result["dns_resolvable"] = int(len(ips) > 0)
        result["num_ips"] = len(ips)
        result["ttl"] = min(ttls) if ttls else np.nan

        try:
            ns_answers = resolver.resolve(
                host, "NS", lifetime=3
            )
            result["num_name_servers"] = len(ns_answers)

        except Exception:
            result["num_name_servers"] = 0

    except Exception:
        pass

    return result


def extract_original_features(ctx):
    url = ctx["url"]
    host = ctx["host"]
    sld = ctx["sld"]

    digits_url = sum(c.isdigit() for c in url)
    digits_host = sum(c.isdigit() for c in host)

    # This is a heuristic, not necessarily the exact
    # random_domain calculation used in the original dataset.
    letters = [c for c in sld if c.isalpha()]
    vowel_ratio = (
        sum(c in VOWELS for c in letters) / len(letters)
        if letters else 0
    )

    random_domain = int(
        len(sld) >= 8
        and vowel_ratio < 0.25
        and shannon(sld) > 3.0
    )

    age = get_domain_age(host)
    dns = get_dns_features(host)

    return {
        "entropy": shannon(url),
        "url_length": len(url),
        "num_www": int(host.startswith("www.")),
        "ratio_digits_url": digits_url / max(len(url), 1),
        "num_subdomains": (
            len([x for x in ctx["sub"].split(".") if x])
        ),
        "length_hostname": len(host),
        "random_domain": random_domain,
        "num_dots": host.count("."),
        "num_hyphens": host.count("-"),
        "ratio_digits_host": digits_host / max(len(host), 1),
        "prefix_suffix": int("-" in sld),
        "num_question_mark": url.count("?"),
        "num_eq": url.count("="),
        "domain_age": age,
        "domain_age_unknown": int(pd.isna(age)),
        **dns
    }


# --------------------------------------------------
# Engineered feature groups from the notebook
# --------------------------------------------------

def extract_url_structure(ctx):
    url = ctx["url"]
    parsed = ctx["p"]
    host = ctx["host"]

    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    url_len = len(url)
    path_len = len(path)
    query_len = len(query)

    segments = [s for s in path.split("/") if s]
    params = [q for q in query.split("&") if q]

    return {
        "path_length": path_len,
        "query_length": query_len,
        "fragment_length": len(fragment),
        "path_depth": len(segments),
        "num_path_segments": len(segments),
        "num_query_params": len(params),
        "path_url_ratio": path_len / max(url_len, 1),
        "query_url_ratio": query_len / max(url_len, 1),
        "hostname_url_ratio": len(host) / max(url_len, 1),
        "ends_with_slash": int(url.endswith("/")),
        "is_http": int(url.lower().startswith("http://"))
    }


def extract_hostname_subdomain(ctx):
    parsed = ctx["p"]
    host = ctx["host"]
    sub = ctx["sub"]
    sld = ctx["sld"]
    suffix = ctx["suffix"]

    host_len = len(host)

    tokens = [
        t for t in re.split(r"[.\-]", host) if t
    ]

    sub_labels = [x for x in sub.split(".") if x]
    tld = suffix.split(".")[-1] if suffix else ""

    try:
        port = parsed.port
    except ValueError:
        port = None

    unique_chars = len(set(host))

    repeats = sum(
        1 for i in range(len(host) - 1)
        if host[i] == host[i + 1]
    )

    return {
        "sld_length": len(sld),
        "tld_length": len(tld),
        "sub_depth": len(sub_labels),
        "host_num_tokens": len(tokens),
        "host_longest_token": max(
            (len(t) for t in tokens), default=0
        ),
        "sld_has_digit": int(
            any(ch.isdigit() for ch in sld)
        ),
        "has_ip_host": int(ctx["is_ip"]),
        "has_punycode": int("xn--" in host),
        "has_userinfo": int("@" in parsed.netloc),
        "has_nonstd_port": int(
            port is not None and port not in (80, 443)
        ),
        "avg_subdomain_length": (
            sum(len(s) for s in sub_labels)
            / max(len(sub_labels), 1)
        ),
        "max_subdomain_length": max(
            (len(s) for s in sub_labels), default=0
        ),
        "subdomain_length_ratio": (
            sum(len(s) for s in sub_labels)
            / max(host_len, 1)
        ),
        "hostname_unique_char_ratio": (
            unique_chars / max(host_len, 1)
        ),
        "hostname_alpha_ratio": (
            sum(c.isalpha() for c in host)
            / max(host_len, 1)
        ),
        "hostname_special_ratio": (
            sum(
                not c.isalnum() and c not in ".-"
                for c in host
            ) / max(host_len, 1)
        ),
        "consecutive_repeat_count": repeats
    }


def extract_sld_randomness(ctx):
    host = ctx["host"]
    sub = ctx["sub"]
    sld = ctx["sld"]

    clean_sld = sld.replace("xn--", "")
    letters = [c for c in clean_sld if c.isalpha()]
    consonant_runs = re.findall(
        r"[^aeiou\W\d_]+", clean_sld
    )
    chars = [c for c in clean_sld if c.isalnum()]

    switches = sum(
        1 for a, b in zip(chars, chars[1:])
        if a.isdigit() != b.isdigit()
    )

    host_parts = host.split(".")

    return {
        "sld_entropy": shannon(clean_sld),
        "sld_max_consonant_run": max(
            (len(r) for r in consonant_runs), default=0
        ),
        "sld_vowel_ratio": (
            sum(c in VOWELS for c in letters) / len(letters)
            if letters else 0.0
        ),
        "sld_digit_letter_switches": switches,
        "domain_entropy": shannon(
            ".".join(host_parts[-2:])
            if len(host_parts) >= 2 else host
        ),
        "subdomain_entropy": shannon(sub)
    }


def extract_lexical_semantics(ctx):
    url = ctx["url"]
    host = ctx["host"]
    lower = url.lower()
    length = len(url)

    vowels = sum(c in "aeiou" for c in lower)
    consonants = sum(
        c in "bcdfghjklmnpqrstvwxyz" for c in lower
    )

    char_types = sum([
        any(c.islower() for c in url),
        any(c.isupper() for c in url),
        any(c.isdigit() for c in url),
        any(c in string.punctuation for c in url)
    ])

    tokens = [
        t for t in re.split(r"[^a-zA-Z0-9]+", url) if t
    ]

    token_lengths = [len(t) for t in tokens] if tokens else [0]

    return {
        "vowel_ratio": vowels / max(length, 1),
        "consonant_ratio": consonants / max(length, 1),
        "character_diversity": char_types / 4.0,
        "unique_char_ratio": len(set(url)) / max(length, 1),
        "punctuation_ratio": (
            sum(c in string.punctuation for c in url)
            / max(length, 1)
        ),
        "token_count": len(tokens),
        "avg_token_length": (
            sum(token_lengths) / max(len(token_lengths), 1)
        ),
        "max_token_length": max(token_lengths),
        "suspicious_token_count": sum(
            t.lower() in SUSPICIOUS_KEYWORDS for t in tokens
        ),
        "host_kw_count": sum(
            host.count(k) for k in SUSPICIOUS_KEYWORDS
        )
    }


def extract_path_query(ctx):
    parsed = ctx["p"]
    path = parsed.path or ""
    query = parsed.query or ""

    combined = path + ("?" + query if query else "")
    lower = combined.lower()

    tokens = [
        t for t in re.split(r"[^a-zA-Z0-9]+", path) if t
    ]

    token_lengths = [len(t) for t in tokens] if tokens else [0]

    ext_match = re.search(
        r"\.([a-z0-9]{2,5})$", path.lower()
    )
    extension = ext_match.group(1) if ext_match else ""

    params = [q for q in query.split("&") if q]
    param_lengths = []
    has_redirect = 0

    for param in params:
        if "=" in param:
            key, value = param.split("=", 1)
            param_lengths.append(len(value))

            if key.lower() in REDIRECT_PARAMS:
                has_redirect = 1
        else:
            param_lengths.append(len(param))

            if param.lower() in REDIRECT_PARAMS:
                has_redirect = 1

    embedded = int(bool(
        re.search(
            r"https?://|www\.",
            path + "?" + query,
            re.IGNORECASE
        )
    ))

    return {
        "num_path_tokens": len(tokens),
        "avg_path_token_length": (
            sum(token_lengths) / max(len(token_lengths), 1)
        ),
        "max_path_token_length": max(token_lengths),
        "path_digit_ratio": (
            sum(c.isdigit() for c in path) / len(path)
            if path else 0.0
        ),
        "path_special_chars": sum(
            combined.count(c) for c in "%@&_~+$!*"
        ),
        "path_kw_count": sum(
            lower.count(k) for k in SUSPICIOUS_KEYWORDS
        ),
        "path_has_risky_ext": int(extension in RISKY_EXT),
        "path_longest_token": max(
            (
                len(t)
                for t in re.split(r"[/\-_.=&?]", combined)
                if t
            ),
            default=0
        ),
        "avg_query_param_length": (
            sum(param_lengths) / len(param_lengths)
            if param_lengths else 0.0
        ),
        "long_query_param_count": sum(
            length > 25 for length in param_lengths
        ),
        "has_embedded_url": embedded,
        "has_redirect_param": has_redirect
    }


def extract_obfuscation(ctx):
    url = ctx["url"]
    length = len(url)

    pct_matches = re.findall(
        r"%[0-9a-fA-F]{2}", url
    )

    hex_sequences = re.findall(
        r"0x[0-9a-fA-F]+|[0-9a-fA-F]{8,}", url
    )

    encoded_delimiters = re.findall(
        r"%(?:2f|3f|3d|26|23|20)",
        url,
        re.IGNORECASE
    )

    unusual = sum(
        ord(c) > 126 or ord(c) < 32
        or c in "<>{}|\\^~[]`"
        for c in url
    )

    mixed = int(
        len(pct_matches) > 0
        and any(c in url for c in "?&=#")
    )

    density = (
        len(pct_matches) * 2.0
        + len(encoded_delimiters) * 3.0
        + unusual * 2.0
    ) / max(length, 1)

    return {
        "pct_encoded_count": len(pct_matches),
        "encoded_char_ratio": (
            len(pct_matches) * 3 / max(length, 1)
        ),
        "hex_sequence_count": len(hex_sequences),
        "encoded_delimiter_count": len(encoded_delimiters),
        "unusual_char_count": unusual,
        "num_non_ascii": sum(ord(c) > 127 for c in url),
        "is_mixed_encoded": mixed,
        "obfuscation_density": density
    }


def extract_entropy_casing(ctx):
    url = ctx["url"]
    host = ctx["host"]
    parsed = ctx["p"]

    path = parsed.path or ""
    query = parsed.query or ""
    combined = path + ("?" + query if query else "")

    host_entropy = shannon(host)
    path_entropy = shannon(combined)
    query_entropy = shannon(query)

    unique_host = len(set(host))

    normalized_entropy = (
        host_entropy / math.log2(max(unique_host, 2))
        if unique_host > 1 else 0.0
    )

    uppercase = sum(c.isupper() for c in url)
    lowercase = sum(c.islower() for c in url)

    return {
        "host_entropy": host_entropy,
        "path_entropy": path_entropy,
        "query_entropy": query_entropy,
        "hostname_entropy_normalized": normalized_entropy,
        "max_component_entropy": max(
            host_entropy, path_entropy, query_entropy
        ),
        "uppercase_ratio": uppercase / max(len(url), 1),
        "lowercase_ratio": lowercase / max(len(url), 1),
        "is_all_lowercase": int(uppercase == 0),
        "repeated_char_ratio_url": (
            1.0 - len(set(url)) / max(len(url), 1)
        )
    }


def extract_platform_brands(ctx):
    host = ctx["host"]
    sub = ctx["sub"]
    sld = ctx["sld"]
    suffix = ctx["suffix"]

    tld = suffix.split(".")[-1] if suffix else ""

    in_sub = int(any(b in sub for b in BRANDS))
    in_sld = int(
        any((b in sld) and (sld != b) for b in BRANDS)
    )

    impersonation = int(in_sub or in_sld)

    def on_platform(domains):
        return any(
            host == domain or host.endswith("." + domain)
            for domain in domains
        )

    shortener = int(on_platform(SHORTENERS))
    free_hosting = int(on_platform(FREE_HOSTING))

    return {
        "is_shortener": shortener,
        "is_free_hosting": free_hosting,
        "is_shared_platform": int(shortener or free_hosting),
        "tld_risky": int(tld in RISKY_TLDS),
        "tld_is_gov_edu": int(
            any(x in {"gov", "edu", "mil"} for x in suffix.split("."))
        ),
        "brand_in_subdomain": in_sub,
        "brand_in_sld_inexact": in_sld,
        "brand_impersonation": impersonation
    }


def derive_infrastructure_dns(original, platform):
    age = original["domain_age"]

    age_clean = (
        age if platform["is_shared_platform"] == 0
        else np.nan
    )

    young = int(age_clean < 365) if pd.notna(age_clean) else 0

    very_new = (
        int(0 <= age_clean <= 30)
        if pd.notna(age_clean) else 0
    )

    ttl = original["ttl"]
    ips = original["num_ips"]
    nameservers = original["num_name_servers"]

    def safe_number(value, default=0):
        return value if pd.notna(value) else default

    return {
        "domain_age_clean": age_clean,
        "age_untrusted": int(pd.isna(age_clean)),
        "is_young_domain": young,
        "is_very_new_domain": very_new,
        "is_low_ttl": int(ttl <= 300) if pd.notna(ttl) else 0,
        "ips_per_ns": (
            ips / (nameservers + 1)
            if pd.notna(ips) and pd.notna(nameservers)
            else np.nan
        ),
        "young_brand_impersonation": (
            young * platform["brand_impersonation"]
        ),
        "young_random_domain": young * original["random_domain"],
        "domain_age_log": np.log1p(
            max(age_clean, 0) if pd.notna(age_clean) else 0
        ),
        "ttl_log": np.log1p(max(safe_number(ttl), 0)),
        "infra_multi_ip": int(ips > 1) if pd.notna(ips) else 0,
        "infra_multi_ns": (
            int(nameservers > 2)
            if pd.notna(nameservers) else 0
        ),
        "infra_diversity_score": (
            int(original["dns_resolvable"] == 1)
            + int(ips > 1) if pd.notna(ips) else 0
        ) + (
            int(nameservers > 2)
            if pd.notna(nameservers) else 0
        ) + (
            int(ttl > 300) if pd.notna(ttl) else 0
        )
    }


def derive_scale_ratios(original, entropy_features):
    host_len = max(original["length_hostname"], 1)
    url_len = max(original["url_length"], 1)
    total_entropy = max(original["entropy"], 0.001)

    return {
        "dots_hostname_ratio": (
            original["num_dots"] / host_len
        ),
        "hyphens_hostname_ratio": (
            original["num_hyphens"] / host_len
        ),
        "subdomains_hostname_ratio": (
            original["num_subdomains"] / host_len
        ),
        "special_chars_url_ratio": (
            original["num_dots"]
            + original["num_hyphens"]
            + original["num_question_mark"]
            + original["num_eq"]
        ) / url_len,
        "entropy_length_ratio": (
            original["entropy"] / url_len
        ),
        "hostname_entropy_length_ratio": (
            entropy_features["host_entropy"] / host_len
        ),
        "path_entropy_ratio": (
            entropy_features["path_entropy"] / total_entropy
        ),
        "query_entropy_ratio": (
            entropy_features["query_entropy"] / total_entropy
        )
    }


def extract_shortcuts(ctx):
    parsed = ctx["p"]
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""

    params = [q for q in query.split("&") if q]

    return {
        "has_path": int(len(path) > 1),
        "has_query": int(bool(query)),
        "has_fragment": int(bool(fragment)),
        "has_query_params": int(len(params) > 0)
    }


# --------------------------------------------------
# Main function called by inference.py
# --------------------------------------------------

def extract_url_features(url):
    ctx = parse_ctx(url)

    original = extract_original_features(ctx)

    structure = extract_url_structure(ctx)
    host = extract_hostname_subdomain(ctx)
    randomness = extract_sld_randomness(ctx)
    lexical = extract_lexical_semantics(ctx)
    path_query = extract_path_query(ctx)
    obfuscation = extract_obfuscation(ctx)
    entropy = extract_entropy_casing(ctx)
    platform = extract_platform_brands(ctx)

    dns_derived = derive_infrastructure_dns(
        original, platform
    )

    ratios = derive_scale_ratios(original, entropy)
    shortcuts = extract_shortcuts(ctx)

    features = {}

    for group in [
        original,
        structure,
        host,
        randomness,
        lexical,
        path_query,
        obfuscation,
        entropy,
        platform,
        dns_derived,
        ratios,
        shortcuts
    ]:
        features.update(group)

    return features
