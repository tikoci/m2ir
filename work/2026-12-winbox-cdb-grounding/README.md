# WinBox CDB grounding (2026-12-27)

Checks the CDB record reading in centrs before promoting it, prompted by
[tikoci/centrs#734](https://github.com/tikoci/centrs/issues/734) and its fix,
[#736](https://github.com/tikoci/centrs/pull/736). Conclusions are in
[`profiles/winbox-cdb/profile.yaml`](../../profiles/winbox-cdb/profile.yaml).

## Method

An M2 parser that follows only
[`physical/nv-message.yaml`](../../physical/nv-message.yaml) (magic, then
TLVs, nothing in between) read all 24 centrs CDB samples at `368d959`, and
the result was compared with the centrs codec at that commit. All 35 records
parse to the last byte, and the two agree on every field.

[`make-fixtures.ts`](make-fixtures.ts) copies the 20 samples WinBox wrote to
`fixtures/winbox-cdb/samples.json`. The test in `test/profiles/winbox-cdb/`
repeats the parse.

## `0xfe0001` is a row id, not a record type

| Sample | Entry | Id |
|---|---|---|
| `admin-nosaved-password-no-group.cdb` | IP, `admin`, alone | 5 |
| `user-with-…-shows-two-entries.cdb` | the same IP and `admin`, second row | 7 |
| `romon-mac-saved-…cdb` | IP with a RoMON agent, first row | 7 |
| `encrypted-saved-by-winbox-4.5-test-one.cdb` | nine entries of every kind | 1 to 9 |

- M2 already names the key `STD_ID`, and WinBox list rows carry their row id
  in it.
- `wbx_to_cdb.py`, written independently, puts the entry's index there.
- `readcdb.py` skips it.
- The type names first appear in centrs `eaa0ffa` (2026-05-02). Neither that
  commit nor its research notes give a source. They fit the ids of the first
  samples, and m2ir copied them from there.

centrs#736 is right to drop them. One detail is narrower than its text: it
ties ids above 255 to files with more than 255 rows, but ids have gaps. A
WinBox-saved file with one record can have id 6, and a local file last
written by WinBox 4.5 (not committed) has one record with id 10.

## The "field count" and "flags" are a TLV

centrs reads the four bytes after `M2` as a u16 field count, always 7, and
u16 flags, where `0x0100` means a saved password. They are key `0x000007`
with tcode `0x00` or `0x01`: a boolean. `readcdb.py` reads them that way.
centrs gets the right answer for every sample, so this is a naming error
there and not a known bug.

## Limits

- The WinBox version is recorded for one sample only (4.5, macOS).
- No WinBox-saved file has a 32-bit row id.
- The renumbering was seen once, on a file with repeated ids.
