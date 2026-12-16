# Real-World Multi-Vector Evaluation Report (Genuine Public Datasets)
Generated: 2026-12-15T15:56:46.869Z | Stored in MongoDB: YES
Total test cases evaluated: **17994** | Observations ingested: **9756**
Batch ingest time: **37173.1 ms** | Full graph correlation time: **2733.7 ms**

## Per-Vector Accuracy & Performance
| Vector | Test Suite | Cases (Pos/Neg) | Accuracy % | Precision % | Recall % | FPR % | F1 | Mean / p95 ms |
|---|---|---|---:|---:|---:|---:|---:|---|
| web | Full Pipeline (Blocklists + Brand Typosquat + ML) | 3000 (1500/1500) | 99.4 | 98.81 | 100 | 1.2 | 0.994 | 0.0225 / 0.0545 |
| web | Zero-Day Lexical Only (Synthetic Demo ML + Typosquat) | 3000 (1500/1500) | 58.73 | 93.67 | 18.73 | 1.2667 | 0.3122 | 0.014 / 0.0288 |
| web | Zero-Day Lexical Only (Held-Out Real-World ML + Typosquat) | 1500 (750/750) | 87.4 | 94.74 | 79.2 | 4.4 | 0.8627 | 0.2848 / 0.4808 |
| crypto | Sanctioned & Scam Wallets vs. Verified Token/Lightlist Contracts | 1502 (1500/2) | 100 | 100 | 100 | 0 | 1 | 0.1424 / 0.2209 |
| email | Email Verification (Built-in Disposable/Lookalike Rules on Real Domains) | 3000 (1500/1500) | 98.57 | 97.21 | 100 | 2.8667 | 0.9859 | 0.3372 / 0.566 |
| telecom | Smishing / SMS Risk Scorer (Real UCI + India SMS Corpora, threshold >= 30) | 2992 (1492/1500) | 69.39 | 100 | 38.61 | 0 | 0.5571 | 0.0564 / 0.0626 |
| mobile | APK Dangerous-Permission Scorer (Drebin-215 Real Malware vs. Benign) | 3000 (1500/1500) | 72.13 | 76.39 | 64.07 | 19.8 | 0.6969 | 0.0021 / 0.005 |

## Detailed Breakdown & Error Analysis
### WEB — Full Pipeline (Blocklists + Brand Typosquat + ML)
- **Sources:** openphish.com/feed.txt, MetaMask/eth-phishing-detect, scamsniffer/scam-database, opendns/public-domain-lists
- **Notes:** Evaluates genuine phishing domains vs. OpenDNS/brand benign domains with blocklist feeds active.
- **Confusion Matrix:** TP=1500, FP=18, TN=1482, FN=0
- **Sample False Negatives:** None
- **Sample False Positives:** ssl-images-amazon.com | google.com.vn | amazon.co.uk | amazon.de | amazon.it

### WEB — Zero-Day Lexical Only (Synthetic Demo ML + Typosquat)
- **Sources:** openphish.com/feed.txt, MetaMask/eth-phishing-detect, scamsniffer/scam-database, opendns/public-domain-lists
- **Notes:** Simulates zero-day phishing using the default synthetic-trained ML model without blocklists.
- **Confusion Matrix:** TP=281, FP=19, TN=1481, FN=1219
- **Sample False Negatives:** aramex.track-qp.com | aramex.track-qu.com | aramex.track-qo.com | aramex.track-qf.com | garena-free-fire-k7f-roblox.en.programy.net.pl
- **Sample False Positives:** ssl-images-amazon.com | google.com.vn | amazon.co.uk | amazon.de | amazon.it

### WEB — Zero-Day Lexical Only (Held-Out Real-World ML + Typosquat)
- **Sources:** openphish.com/feed.txt, MetaMask/eth-phishing-detect, scamsniffer/scam-database, opendns/public-domain-lists
- **Notes:** Trains L2 logistic regression on 50% of real phishing/OpenDNS domains and evaluates unseen 50% without blocklists.
- **Confusion Matrix:** TP=594, FP=33, TN=717, FN=156
- **Sample False Negatives:** btcetf.space | btcetftken.info | btcetftken.pro | btcetftoken.info | btcetftoken.pro
- **Sample False Positives:** amazon.co.jp | amazon.es | amazon.com.br | amazon.cn | amazon.com.au

### CRYPTO — Sanctioned & Scam Wallets vs. Verified Token/Lightlist Contracts
- **Sources:** data/fraud-wallets.json, 0xB10C/ofac-sanctioned-btc, 0xB10C/ofac-sanctioned-eth, MyEtherWallet/addresses-darklist, scamsniffer/address.json, MyEtherWallet/addresses-lightlist
- **Notes:** Checks genuine OFAC/MEW/ScamSniffer addresses against verified non-scam Ethereum addresses.
- **Confusion Matrix:** TP=1500, FP=0, TN=2, FN=0
- **Sample False Negatives:** None
- **Sample False Positives:** None

### EMAIL — Email Verification (Built-in Disposable/Lookalike Rules on Real Domains)
- **Sources:** disposable-email-domains/disposable_email_blocklist.conf, opendns/public-domain-lists, data/brands.json
- **Notes:** Tests verifyEmail() directly against real disposable email blocklist domains vs. genuine non-disposable domains.
- **Confusion Matrix:** TP=1500, FP=43, TN=1457, FN=0
- **Sample False Negatives:** None
- **Sample False Positives:** contact@googleadservices.com | contact@googleusercontent.com | contact@googletagservices.com | contact@amazonaws.com | contact@googletagmanager.com

### TELECOM — Smishing / SMS Risk Scorer (Real UCI + India SMS Corpora, threshold >= 30)
- **Sources:** UCI SMSSpamCollection, india-spam-sms-classification
- **Notes:** Evaluates analyzeMessage() on real-world ham and spam/smishing SMS texts.
- **Confusion Matrix:** TP=576, FP=0, TN=1500, FN=916
- **Sample False Negatives:** uci-smsspam#1:FreeMsg Hey there darling it's been 3 week's now | uci-smsspam#3:Had your mobile 11 months or more? U R entitled  | uci-smsspam#4:SIX chances to win CASH! From 100 to 20,000 poun | uci-smsspam#6:XXXMobileMovieClub: To use your credit, click th | uci-smsspam#7:England v Macedonia - dont miss the goals/team n
- **Sample False Positives:** None

### MOBILE — APK Dangerous-Permission Scorer (Drebin-215 Real Malware vs. Benign)
- **Sources:** data/brands.json, AssoEchap/stalkerware-indicators, Drebin-215 Android Malware Dataset
- **Notes:** Scores real Android malware vs. benign APKs using apkParser dangerous-permission weights (>= 30).
- **Confusion Matrix:** TP=961, FP=297, TN=1203, FN=539
- **Sample False Negatives:** drebin-5 | drebin-7 | drebin-13 | drebin-14 | drebin-15
- **Sample False Positives:** drebin-5568 | drebin-5570 | drebin-5573 | drebin-5574 | drebin-5597
