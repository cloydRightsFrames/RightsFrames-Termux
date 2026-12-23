# Infringement: responding to it, and reporting it to us

## Part A. Someone may be copying RightsFrames

### 1. Check that it is infringement

Much copying is allowed. Do not send a notice about any of these:

- code from **v0.4.0 or earlier** (MIT), or the verifier and other MIT files, with the
  copyright notice kept;
- FSL code used internally, for research, for education, or in services to a licensee;
- a version more than **two years old** (by then Apache-2.0);
- the same idea, protocol or standard written independently: copyright does not cover
  ideas, and RFC 9162, FIPS 204 and FIPS 205 belong to everyone;
- a truthful mention, comparison or criticism.

It may be infringement when FSL code is in a **competing** commercial product or service,
when license or copyright notices were stripped, or when the name is used so that customers
could be confused. Note whether the copied part is human-authored: AI-generated parts may
not be protected (see `docs/IP-OWNERSHIP.md`), and a claim must not hide that.

### 2. Preserve evidence, before any contact

- Save the page as PDF and screenshot, with URL, date and time. Also save it at
  web.archive.org.
- Download the copied files and record their SHA-256.
- Make a side-by-side of their lines and ours, with our commit hash and date.
- Append the evidence hashes to the RightsFrames ledger, so they are anchored and
  independently time-stamped.

### 3. Go up one step at a time

1. **Friendly message** (template 1). Most cases are mistakes and end here.
2. **Formal notice** (template 2) if there is no fix in 14 days.
3. **Takedown notice to the host** (template 3), for copyright only. GitHub:
   https://docs.github.com/site-policy/content-removal-policies
4. **Lawyer**, before threatening or starting a lawsuit. A federal copyright suit needs a
   registration first; the Copyright Claims Board (ccb.gov) hears small claims.

### Template 1: friendly message

> Subject: RightsFrames code in [project]
>
> Hello [name],
>
> I'm Charlie Loyd, the author of RightsFrames. I came across [project] at [URL], and
> [file or feature] appears to come from RightsFrames [version, file, commit].
>
> That version is under FSL-1.1-ALv2, which doesn't allow [what they are doing]. It may
> well be an oversight. Could you [restore the notice / remove the code / talk to me about a
> commercial license] by [date, 14 days away]? If I've misread it, please tell me how.
>
> Thank you,
> Charlie Loyd

### Template 2: formal notice

> Subject: Notice of license violation: RightsFrames
>
> [Name or company],
>
> I own the rights in RightsFrames. I wrote to you on [date] and have had no resolution.
>
> 1. Work: RightsFrames [version], [URL and commit], published [date].
> 2. License: FSL-1.1-ALv2, [URL of LICENSE at that commit].
> 3. Your use: [exact files and URLs], captured on [date]. A comparison is attached.
> 4. Why it is not permitted: [the clause and the facts].
>
> Please, by [date, 14 days away], [remove it / comply / agree a commercial license] and
> confirm in writing. I reserve all rights.
>
> Charlie Loyd

### Template 3: DMCA takedown notice (17 U.S.C. § 512(c)(3))

**Warning:** this is signed under penalty of perjury, and knowingly misrepresenting that
something infringes makes the sender liable for damages (§ 512(f)). The sender must consider
fair use and the licenses first. The other side can file a counter-notice, which ends in the
content coming back unless a lawsuit is filed. It is for copyright, not for the name.

> 1. I own the copyright in the human-authored parts of RightsFrames: [URL, version,
>    files]. [Registration number, if any.]
> 2. The infringing material is at: [exact URLs, one per line].
> 3. It copies: [our file and lines] in [their file and lines]. Our file is licensed under
>    FSL-1.1-ALv2, which does not permit this use because [facts].
> 4. Contact: [legal name, address, phone, email].
> 5. I have a good faith belief that use of the material described above is not authorized
>    by the copyright owner, its agent, or the law. I have considered fair use.
> 6. The information in this notice is accurate, and under penalty of perjury, I am the
>    owner, or authorized to act for the owner, of an exclusive right that is allegedly
>    infringed.
>
> Signature: ____________________  Date: ____________

For misuse of the **name**, use the host's trademark form instead, and point to
[`TRADEMARKS.md`](../TRADEMARKS.md).

## Part B. You think RightsFrames infringes your rights

Email charlieloydrightsframes2027@gmail.com with the subject "IP concern". Say what your
work is, where it appears in RightsFrames (file, line, commit), what right or license is
involved, and what would put it right.

You will get an acknowledgement within 5 days and an answer within 30. If the concern is
well founded, the material is credited, licensed, replaced or removed, and the change is
recorded in the changelog.

## Part C. Not infringing others

- Copy no code, text, image or logo into the repository without its source, its license and
  a row in [`THIRD-PARTY-NOTICES.md`](../THIRD-PARTY-NOTICES.md).
- Treat AI output like a contribution from a stranger: if a long or distinctive block looks
  copied, search for it before merging.
- Name other companies' products only to identify them, and claim no endorsement.
- **Patents:** no patent search of RightsFrames has been done. Do not tell a buyer that
  one has.
