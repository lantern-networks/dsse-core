# Sensitive Data

**Sensitive Data** is the library DLP looks in: the built-in identifiers, your own custom identifiers and
exact-data-match datasets, and an allowlist of values to ignore. Nothing here is checked on its own. A policy in
**DLP Policies** chooses what to detect from this library, and an **Internet Access** rule applies the policy to
traffic. The screen has three tabs: **Identifiers**, **Exact-Data-Match** and **Allowlist**.

## Identifiers

**Built-in identifiers (always available)** can be chosen in any policy without setting anything up:

| Identifier | What it finds |
|---|---|
| **My Number** | Japanese individual numbers whose check digit is valid. |
| **Corporate Number** | Japanese corporate numbers whose check digit is valid. |
| **Credit card** | Card numbers with a card issuer's leading digits and length that pass the card-number checksum. |
| **API keys / secrets** | Recognised key and token formats and private-key headers; not every kind of secret. |
| **Email address** | Email addresses. |
| **Phone number (JP mobile)** | Japanese mobile numbers starting 070, 080 or 090. |

**Custom identifiers** lists the ones you add, up to 64, with their **Kind** (**Pattern** or **Keyword list**),
**Definition** and **Description**. To add one:

1. Select **+ Add identifier**.
2. **Name**: 2–40 characters, in any language, starting with a letter; letters, digits, `_` and `-` only, no
   spaces. Policies choose the identifier by this name and findings show it, so put nothing secret in it.
3. Optional: **Description (optional)**.
4. **How should it match?**
   - **A pattern (e.g. EMP-123456)**: enter a regular expression (RE2) in **Pattern**, such as `EMP-[0-9]{6}`.
     Every repeat needs an upper limit: `[0-9]{4,8}` is accepted, but `+`, `*` and `{4,}` are refused, and so are
     `^`, `$` and `\b`. A pattern that could match more than 512 bytes, or that also matches empty text (such as
     `[0-9]{0,6}`), is refused too, and the pattern itself can be at most 512 bytes long. **Ignore
     upper/lowercase** makes it match either case.
   - **A keyword list (exact words/phrases)**: enter up to 256 words or phrases in **Keywords (one per line)**,
     each up to 128 bytes. Each is found wherever it appears, with upper and lower case distinguished.
5. Optional: paste text into **Try it (paste sample text)** to see how many matches it finds. The browser does
   this count, so it is only a guide.
6. Select **Save**. If the server refuses the pattern, the form shows why and nothing is saved.

**Edit** opens the same form. **Delete** deletes the identifier after you confirm. While a DLP policy uses an
identifier, it can be neither renamed nor deleted: the screen names the policies that use it, and you remove it
from them first. To give an identifier in use a new name, add it again under the new name, choose the new one in
those policies, then delete the old one.

## Exact-Data-Match

A dataset is a list of your own values, such as customer IDs or employee numbers, that DLP finds wherever one of
them appears exactly. The values are turned into hashes when you save and cannot be shown again; the list shows
each dataset's name and **Values fingerprinted**.

1. Select **+ Add dataset**.
2. **Dataset name (identifier)**: the same naming rules as a custom identifier. Findings use this name.
3. **Exact values (one per line)**, up to 100,000. Each value is a single token of ASCII letters, digits and
   `- _ . @ +`, up to 128 characters. Case, `-` and `_` are ignored when comparing, and a value shorter than five
   characters after that is ignored. A value with spaces or other characters is refused, and nothing is saved.
4. Select **Fingerprint**. The confirmation says how many values were registered; values that are the same once
   case, `-` and `_` are ignored count once.

In an upload, a value is found only as a whole token: on each side there must be the start or end of the text,
or a character other than ASCII letters, digits and `- _ . @ +`, such as a space, a comma or Japanese text. A
`.`, `@` or `+` at either edge is set aside, so a value followed by a full stop, as at the end of an English
sentence, is found.

**Replace…** opens the form with the dataset's name, which cannot be changed there. The values you enter replace
all of the dataset's values, so include the ones you want to keep. To make a dataset under another name, use
**+ Add dataset**. **Delete** removes the dataset after you confirm. A dataset that a DLP policy uses cannot be
deleted until the policy stops using it: the screen names the policies that use it, and you remove it from them
first.

## Allowlist

Values DLP treats as known to be safe, such as a test card number, a sample My Number in a template or a shared
mailbox's address. An allowlisted value is not reported and is never blocked, in any policy. My Number,
Corporate Number, card and phone numbers are compared ignoring separators such as spaces and hyphens; email
addresses ignoring case; everything else, including custom identifiers and datasets, must match exactly.

Select **+ Add value**, enter it in **Value DLP should ignore (e.g. a test card)** and select **Add**; up to
1,000 values. **Remove** takes a value off the list after you confirm, and DLP reports it again. The values are
kept as entered and shown to everyone who can read this screen, so add only values you have confirmed are not
sensitive, never real customer data or secrets in use.

## Notes

- Administrators can change the library. The **Analyst** and **Auditor** roles can read it.
- An operator sees this screen after entering a customer tenant, while that tenant lets the operator run it (see
  [Operator access](operator-access.md)), and changes that tenant's library.
- For an administrator, the screen appears only when the organization can use DLP. If the **DLP** section is
  missing from the navigation, ask the operator of the deployment.

## More

- [DLP](../dlp.md#what-can-be-detected): the detectors, pattern limits, datasets and the allowlist in detail.
