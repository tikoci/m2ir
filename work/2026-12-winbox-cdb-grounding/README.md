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

[`make-fixtures.ts`](make-fixtures.ts) copies the samples WinBox wrote to
`fixtures/winbox-cdb/samples.json`: those 20, and one added later from the
session under "Ids carry on between files". The test in `test/profiles/winbox-cdb/`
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

## Ids carry on between files

centrs wrote three open files. In one WinBox 4.5 (macOS) session, each was
opened in turn, given new entries, and saved:

| File | Ids centrs wrote | Ids WinBox saved |
|---|---|---|
| a | 1 to 255 | 1 to 257; two entries added |
| b | 1 to 300 | 257 to 558; two entries added |
| c | 1, 255, 300 | 558 to 561; one entry added |

- WinBox read the 32-bit ids centrs wrote. It wrote 256 and up as tcode
  `0x08`, little-endian, and 255 and below as `0x09`.
- b and c start at the last id of the file before them. A count kept by the
  running program explains that; the repeated id at each boundary is not
  explained.
- WinBox was then closed, and each file was reopened to check the rows. By
  modification time, that did not rewrite a or b, so opening a file does not
  save new ids by itself.
- The centrs reader before #736 fails on all three, c included.

The sample `saved-by-winbox-4.5-row-ids-above-255.cdb` is c without its last
row, which held a password. a and b are not committed.

## The "field count" and "flags" are a TLV

centrs reads the four bytes after `M2` as a u16 field count, always 7, and
u16 flags, where `0x0100` means a saved password. They are key `0x000007`
with tcode `0x00` or `0x01`: a boolean. `readcdb.py` reads them that way.
centrs gets the right answer for every sample, so this is a naming error
there and not a known bug.

## Limits

- The WinBox version is recorded for two samples only (4.5, macOS).
- The count carrying on between files was seen in one session.
- Nothing here separates renumbering on load from renumbering on save.
