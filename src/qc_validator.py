import re

BANNED_PHRASES = [
    "free",
    "at no cost",
    "no cost",
    "zero data retention",
    "never train",
    "guaranteed",
]
REQUIRED_FOOTER_PARTS = ["reply", "123 main st"]


def validate_email(subject: str, body: str, is_followup: bool = False, has_links: bool = False) -> list[str]:
    errors = []
    text = f"{subject}\n{body}".strip()
    lower = text.lower()
    words = re.findall(r"\b\w+\b", body)

    if is_followup and not subject.startswith("Re:"):
        errors.append("Follow-up subject must start with Re:")
    if not is_followup and has_links:
        errors.append("Email 1 must not contain links")
    if "!" in text:
        errors.append("Exclamation marks are not allowed")
    if len(words) > 120:
        errors.append(f"Body too long ({len(words)} words)")
    for phrase in BANNED_PHRASES:
        if re.search(rf"\b{re.escape(phrase)}\b", lower):
            errors.append(f"Banned phrase found: {phrase}")
    for part in REQUIRED_FOOTER_PARTS:
        if part not in lower:
            errors.append(f"Missing required compliance text: {part}")

    sentences = [s.strip() for s in re.split(r"[.!?]+", body) if s.strip()]
    for s in sentences:
        if len(re.findall(r"\b\w+\b", s)) > 30:
            errors.append("Sentence exceeds 30 words")
            break
    return errors


def main() -> None:
    samples = [
        (
            "initial_ok",
            "security forms at Zocks",
            'Hi Drew,\n\nQuick question on security reviews at Zocks.\n\nOur tool drafts answers from your SOC 2 report and policies. Every line cites its source and waits for approval.\n\nOpen to testing one old redacted form?\n\nReply "pass" and I will stop.\n\nAnjali\n123 Main St, San Francisco, CA 94105',
            False,
            False,
        ),
        (
            "bad_free",
            "free audit",
            'Hi,\n\nFree security check.\n\nReply "pass" to stop.\n\n123 Main St',
            False,
            False,
        ),
        (
            "bad_link",
            "check this",
            'Hi,\n\nSee https://example.com.\n\nReply "pass" to stop.\n\n123 Main St',
            False,
            True,
        ),
        (
            "bad_followup_subject",
            "checking in",
            'Hi,\n\nFollowing up.\n\nReply "pass" to stop.\n\n123 Main St',
            True,
            False,
        ),
    ]

    for name, subj, body, is_fu, links in samples:
        errs = validate_email(subj, body, is_fu, links)
        print(f"{name}: {'PASS' if not errs else 'FAIL -> ' + '; '.join(errs)}")


if __name__ == "__main__":
    main()