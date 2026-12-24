# Independent advertising smoke corpus

Selected 2026-12-09 from the operator's public technical documentation, independently of the candidate list.

| Host | Role | Source |
|---|---|---|
| googleads.g.doubleclick.net | AdSense ad request | https://developers.google.com/publisher-ads-audits/reference/audits/ad-request-from-page-start |
| securepubads.g.doubleclick.net | Google Publisher Tag ad request | https://developers.google.com/publisher-ads-audits/reference/audits/ad-request-from-page-start |
| pagead2.googlesyndication.com | AdSense ad scripts | https://developers.google.com/publisher-ads-audits/reference/audits/loads-ad-tag-over-https |
| ad.doubleclick.net | Campaign Manager placement tags | https://support.google.com/campaignmanager/answer/2826636?hl=en |

This deliberately small corpus covers one operator, without claims of population representativeness, independent operator groups, exclusive domain use, or full application efficacy. No live ad requests are sent. Missing hits are reported, not silently added to the candidate. Existing critical-service and structural gates remain blocking. No admission or redistribution authorization is implied.

## Separate acquisition cycles — 2026-12-09
AdAway CI 11, run 48312911757, commit dcfe7e1bb0cacd4f609127f61961a805c49a518d: success. Compared against successful run 48194615325 (411128ee971cb344dcc8b8724f387834d50e8433). Acquisitions at 00:17:12.476940 UTC and 13:29:55.075994 UTC, separated by 47562.599054 seconds. Source and candidate hashes unchanged; attribution unchanged. Java and signed rehearsal recovery checks passed in both runs. Two separately timed review cycles, not a single persistent signing state across runs; no upstream editorial change demonstrated. No production admission. Android CI 185 on the same commit also succeeded (48312911745). Remaining: rights review, operational admission and production trust anchors.
