// Mid-session intruder against VaultBox: the same intruder program is run on two key schedules.
//   published: the session key stays in memory until the buffer is sent (Algorithm 2 of the paper, test.cpp from session 2 on)
//   split:     line key, symbol key, and next session key are derived at once, and the session key is deleted
// Line encryption, symbol coding, decoding, and every check at the receiver are the functions of lib.cpp.
#include "lib.hpp"
#include <map>
#include <sstream>
using CryptoPP::SecByteBlock; using std::string; using std::vector;
static const string SALT = "authenticated encryption example";
static std::mt19937_64 rng(20261228);
static int pick(int a, int b) { return std::uniform_int_distribution<int>(a, b)(rng); }

static string h16(const string& s) {                       // SHA-256 cut to 16 bytes, as in test.cpp
    CryptoPP::SHA256 h; string d(32, 0); h.Update((const CryptoPP::byte*)s.data(), s.size()); h.Final((CryptoPP::byte*)&d[0]);
    return d.substr(0, 16);
}
static SecByteBlock block(const string& s) { return SecByteBlock((const CryptoPP::byte*)s.data(), s.size()); }
static string text(const SecByteBlock& b) { return string((const char*)b.data(), b.size()); }
struct Keys { SecByteBlock e{16}, iv{16}, a{16}; };
static Keys expand(const string& master) {
    Keys k; DeriveKeyAndIV(master, SALT, 100, k.e, 16, k.iv, 16, k.a, 16); return k;
}
struct Session { Keys line; string symbolKey, nextKey, inMemory; };   // inMemory: the session key itself, "" if deleted
static Session open_session(const string& ks, bool split) {
    Session s;
    if (!split) { s.line = expand(ks); s.symbolKey = ks; s.nextKey = h16(ks); s.inMemory = ks; }
    else { s.line = expand(h16(ks + "|lines")); s.symbolKey = h16(ks + "|symbols"); s.nextKey = h16(ks + "|next"); s.inMemory = ""; }
    return s;
}
static string line_text(int seq, const string& what) {     // sequence number first, as in test.cpp; 30 bytes give 64 once encrypted
    char b[64]; snprintf(b, sizeof b, "%05d?%-24s", seq, what.c_str()); return b;
}
static bool opens(const string& key, const string& akey, const SecByteBlock& iv, const string& entry) {
    try { decryptAlert(block(key), iv, block(akey), entry); return true; } catch (const CryptoPP::Exception&) { return false; }
}

enum Attack { NONE, NO_KEY, REWRITE, OLD_LINE, TRUNCATE, NEWEST };
struct Outcome { bool keyFound = false, alert = false, changed = false; string why; };

static Outcome trial(bool split, Attack attack) {
    const int R = redundancyFactor, T = maxAlerts, N = bufferSize;
    Outcome out;
    vector<string> box(T, string(64, 'n'));                // sender's buffer
    vector<SecByteBlock> eM(T), aM(T);                     // receiver's stored keys per slot
    vector<unsigned long> slotSeq(T, 0);
    unsigned long prevSeq = 0; string prevAlert; int seq = 0;
    string ks = h16("start" + std::to_string(rng()));
    int targetSeq = 0;
    for (int session = 1; session <= 2; session++) {
        int lines = session == 1 ? N : 7;                  // session 2 leaves 9 slots with lines of session 1
        int takeover = pick(3, 6);                         // the intruder owns the machine after this many lines of session 2
        vector<unsigned long> order(T), indices(T);
        std::iota(order.begin(), order.end(), 0); std::iota(indices.begin(), indices.end(), 0);
        std::mt19937 g(rng()); std::shuffle(order.begin(), order.end(), g);
        Session s = open_session(ks, split);
        SecByteBlock e = s.line.e, a = s.line.a; int count = 0;
        for (int n = 1; n <= lines; n++) {
            seq++;
            string msg = line_text(seq, n == 2 && session == 2 ? "su: intruder became root" : "sshd: ordinary event");
            for (int r = 0; r < R; r++) {
                forwardKeygen(e, e, a);
                box[order[count]] = encryptAlert(e, s.line.iv, a, msg); slotSeq[order[count]] = seq; count++;
            }
            if (session == 2 && n == takeover && attack != NONE) {
                // ---- everything below uses only what is in memory now: s, e, a, order, count, seq, box, slotSeq ----
                targetSeq = attack == OLD_LINE ? 0 : seq - n + 2;                    // the line that shows the intrusion
                if (attack == OLD_LINE) targetSeq = slotSeq[order[lines * R]];       // a slot that this session will not fill again
                vector<int> slots; for (int t = 0; t < T; t++) if ((int)slotSeq[t] == targetSeq) slots.push_back(t);
                string forged = line_text(targetSeq, "cron: ordinary event");
                if (attack == NO_KEY) for (int t : slots) box[t][20] ^= 1;
                if (attack == NEWEST) {                                              // the key of the newest copy is still in memory
                    box[order[count - 1]] = encryptAlert(e, s.line.iv, a, line_text(seq, "cron: another event")); out.keyFound = true; targetSeq = -1;
                }
                if (attack == TRUNCATE) {                                            // drop lines 2.. of this session, reuse the numbers
                    int keep = 1; seq = seq - n + keep; count = keep * R; n = keep; lines = keep + (lines - takeover); targetSeq = -1;
                }
                if (attack == REWRITE || attack == OLD_LINE) {
                    // key search by trial decryption: every secret in memory, everything the program derives, 60 steps of the chain
                    vector<string> secrets = {s.inMemory, s.symbolKey, s.nextKey, text(e), text(a), text(s.line.iv)};
                    vector<string> starts;
                    for (auto& x : secrets) if (!x.empty())
                        for (const string& y : {x, h16(x), h16(x + "|lines"), h16(x + "|symbols"), h16(x + "|next")}) { starts.push_back(y); starts.push_back(text(expand(y).e)); }
                    size_t done = 0;
                    for (int t : slots) {
                        bool ok = false;
                        for (auto& st : starts) {
                            SecByteBlock ke = block(st), ka(16);
                            for (int step = 0; step < 2 * T && !ok; step++) {
                                forwardKeygen(ke, ke, ka);
                                if (opens(text(ke), text(ka), s.line.iv, box[t])) { box[t] = encryptAlert(ke, s.line.iv, ka, forged); ok = true; }
                            }
                            if (ok) break;
                        }
                        if (ok) done++; else box[t] = encryptAlert(e, s.line.iv, a, forged);   // no key: try the current one
                    }
                    out.keyFound = done == slots.size();
                }
            }
        }
        // send, receive, and check with the functions of lib.cpp
        vector<string> rbox(T);
        SecByteBlock kc = block(s.symbolKey);
        std::ostringstream log; auto* old = std::cout.rdbuf(log.rdbuf());
        try {
            for (;;) {                                         // nothing is lost here; resend if the symbols do not suffice
                vector<vbSymbol> sym; sendVaultBox(kc, kc, kc, box, indices, sym); rbox.assign(T, "");
                try { readVaultBox(kc, kc, kc, rbox, sym); } catch (const std::runtime_error& ex) { if (string(ex.what()) == "not enough symbols") continue; throw; }
                bool full = true; for (auto& m : rbox) full = full && !m.empty();
                if (full) break;
            }
            decryptVaultBox(s.line.e, s.line.iv, s.line.a, count, prevSeq, prevAlert, rbox, order, eM, aM);
        } catch (const std::exception& ex) { if (session == 2) { out.alert = true; out.why = ex.what(); } else { std::cout.rdbuf(old); throw; } }
        std::cout.rdbuf(old);
        if (session == 2) {
            if (log.str().find("Alert: ") != string::npos) { out.alert = true; out.why = "failed check, session goes on"; }   // patched library
            if (log.str().find("missing sequence") != string::npos) { out.alert = true; out.why = "gap in the numbers"; }
            if (log.str().find("mismatch") != string::npos) { out.alert = true; out.why = "copies differ"; }
            bool seen = false; for (auto& m : rbox) if (m.find("intruder became root") != string::npos) seen = true;
            out.changed = !seen;
        }
        ks = s.nextKey;
    }
    return out;
}

int main(int argc, char** argv) {
    int trials = argc > 1 ? atoi(argv[1]) : 1000;
    if (argc > 2) rng.seed(20261228 + atoi(argv[2]));
    const char* names[] = {"no attack", "change without a key", "rewrite a line of this session", "rewrite a line of the last session", "drop lines and reuse their numbers", "rewrite the newest copy with its key"};
    printf("schedule,attack,trials,key_found,alert_raised,intrusion_line_gone,undetected\n");
    std::map<string, int> why;
    for (int split = 0; split < 2; split++) for (int at = 0; at < 6; at++) {
        int k = 0, al = 0, ch = 0, un = 0;
        for (int t = 0; t < trials; t++) { Outcome o = trial(split, (Attack)at); k += o.keyFound; al += o.alert; ch += o.changed && !o.alert; un += !o.alert && at != 0; if (o.alert) why[string(split ? "split: " : "published: ") + names[at] + " -> " + o.why]++; }
        printf("%s,%s,%d,%d,%d,%d,%d\n", split ? "split" : "published", names[at], trials, k, al, ch, un);
    }
    for (auto& w : why) fprintf(stderr, "%6d  %s\n", w.second, w.first.c_str());
}
