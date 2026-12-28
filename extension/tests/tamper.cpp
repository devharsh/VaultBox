// What happens to a session when messages are changed on the way, or lines are changed in the sender's buffer?
// Every trial is a chain of three sessions with 10 lines of 3 copies (30 entries, 90 messages). Session 2 is attacked, session 3 is clean.
// The same program is built with the published lib.cpp (-DPUBLISHED) and with the patched one. All coding and checking is done by the library.
//   changed    n of the 90 messages are changed: one bit flipped, cut short, random bytes, a message of session 1, or emptied
//   lost       n of the 90 messages are removed (for comparison)
//   buffer     n of the 30 encrypted lines in the buffer are changed by an intruder without a key, before coding
//   neighbor   one number in the neighbor list of n messages is changed (published format only: the list is sent in the clear)
//   number     the message number of n messages is changed (patched only)
//   lengths    lines of 1 to 200 characters in one session, nothing changed (patched only)
#include "lib.hpp"
#include <map>
#include <sstream>
using CryptoPP::SecByteBlock; using std::string; using std::vector;
static std::mt19937_64 rng;
static int pick(int a, int b) { return std::uniform_int_distribution<int>(a, b)(rng); }
static string random_text(int n) { string s(n, 0); for (auto& c : s) c = (char)pick(97, 122); return s; }
static SecByteBlock key16() { SecByteBlock k(16); for (auto& b : k) b = (CryptoPP::byte)pick(0, 255); return k; }

struct Sum { long runs = 0, rejected = 0, entries = 0, wrong = 0, lines = 0, complete = 0, falseLine = 0, lineAlerts = 0, stopped = 0, nextLines = 0, nextAlerts = 0; };

static void damage(string& m, const vector<vbSymbol>& old) {
    string before = m;
    do { m = before; switch (pick(0, 4)) {
        case 0: m[pick(0, (int)m.size() - 1)] ^= (char)(1 << pick(0, 7)); break;
        case 1: m.resize(pick(1, (int)m.size() - 1)); break;
        case 2: for (auto& c : m) c = (char)pick(0, 255); break;
        case 3: m = old[pick(0, (int)old.size() - 1)].data; break;
        default: m.clear(); } } while (m == before);
}

static void trial(const string& what, int n, Sum& t) {
    const int R = redundancyFactor, T = maxAlerts, N = bufferSize;
    vector<string> box(T, string(64, 'n')); vector<SecByteBlock> eM(T), aM(T);
    SecByteBlock e = key16(), a(16), iv = key16(); unsigned long prevSeq = 0; string prevAlert; int seq = 0;
    vector<vbSymbol> first; t.runs++;
    for (int session = 1; session <= 3; session++) {
        SecByteBlock kc = key16(), startE = e;
        vector<unsigned long> order(T), ix(T); std::iota(order.begin(), order.end(), 0); std::iota(ix.begin(), ix.end(), 0);
        std::mt19937 g(rng()); std::shuffle(order.begin(), order.end(), g);
        vector<string> text(T); int count = 0;
        for (int l = 0; l < N; l++) {
            string msg = std::to_string(++seq) + "?"; msg += random_text(what == "lengths" ? pick(1, 200) : 30 - (int)msg.size());
            for (int r = 0; r < R; r++) { forwardKeygen(e, e, a); text[order[count]] = msg; box[order[count]] = encryptAlert(e, iv, a, msg); count++; }
        }
        vector<char> bad(T, 0);
        vector<string> sent = box;
        if (session == 2 && what == "buffer") for (int c = 0; c < n; ) { int s = pick(0, T - 1); if (!bad[s]) { bad[s] = 1; c++; sent[s][pick(0, (int)sent[s].size() - 1)] ^= 1; } }
        vector<vbSymbol> sym; vector<string> rbox;
        std::ostringstream log; auto* old = std::cout.rdbuf(log.rdbuf());
        // sessions 1 and 3 stand for clean sessions: send again until the messages suffice
        for (;;) {
            sym.clear(); sendVaultBox(kc, kc, kc, sent, ix, sym); if (session == 2) break;
            rbox.assign(T, ""); vector<vbSymbol> copy = sym;
            try { readVaultBox(kc, kc, kc, rbox, copy); } catch (const std::runtime_error&) { continue; }
            bool full = true; for (auto& x : rbox) full = full && !x.empty(); if (full) break;
        }
        if (session == 1) first = sym;
        if (session == 2 && what != "buffer" && what != "lengths") {
            std::shuffle(sym.begin(), sym.end(), rng);
            if (what == "lost") sym.resize(sym.size() - n);
            if (what == "changed") for (int c = 0; c < n; c++) damage(sym[c].data, first);
            if (what == "neighbor") for (int c = 0; c < n; c++) { auto& v = sym[c].indices; int x; do x = pick(0, T - 1); while (std::count(v.begin(), v.end(), x)); v[pick(0, (int)v.size() - 1)] = x; }
#ifndef PUBLISHED
            if (what == "number") for (int c = 0; c < n; c++) sym[c].number += pick(1, 1000);
#endif
            std::shuffle(sym.begin(), sym.end(), rng);
        }
        rbox.assign(T, ""); bool stopped = false; long rejected = 0, lineAlerts = 0;
        vector<string> arrived(T);
        try {
#ifdef PUBLISHED
            readVaultBox(kc, kc, kc, rbox, sym); arrived = rbox;
            decryptVaultBox(startE, iv, a, count, prevSeq, prevAlert, rbox, order, eM, aM);
#else
            vbReport r1 = readVaultBox(kc, kc, kc, rbox, sym); arrived = rbox; rejected = r1.rejected;
            vbReport r2 = decryptVaultBox(startE, iv, a, count, prevSeq, prevAlert, rbox, order, eM, aM); lineAlerts = r2.rejected;
#endif
        } catch (const std::exception&) { stopped = true; if (arrived == vector<string>(T)) arrived = rbox; }
        std::cout.rdbuf(old);
        std::map<string, int> read; for (int s = 0; s < T; s++) if (rbox[s] == text[s]) read[text[s]]++;
        if (session == 2) {
            t.stopped += stopped; t.rejected += rejected; t.lineAlerts += lineAlerts; t.lines += read.size(); t.complete += (int)read.size() == N;
            for (int s = 0; s < T; s++) { if (arrived[s].empty()) continue; if (arrived[s] == sent[s]) t.entries++; else if (rbox[s] != text[s]) t.wrong++; }
            for (int s = 0; s < T; s++) if (!bad[s] && !arrived[s].empty() && arrived[s] == sent[s] && !stopped && rbox[s] != text[s]) t.falseLine++;
#ifdef PUBLISHED
            if (stopped) return;       // the published test program ends here
#endif
        }
        if (session == 3) { t.nextLines += read.size(); t.nextAlerts += rejected + lineAlerts; }
    }
}
int main(int argc, char** argv) {
    int runs = atoi(argv[1]), seed = atoi(argv[2]); rng.seed(4100 + seed); srand(4100 + seed);
#ifdef PUBLISHED
    const char* lib = "published"; vector<std::pair<string, vector<int>>> plan = {{"changed", {0, 1, 5, 23, 45}}, {"lost", {1, 5, 9, 14, 23, 36, 45, 54, 63}}, {"buffer", {1, 3}}, {"neighbor", {1}}};
#else
    const char* lib = "patched"; vector<std::pair<string, vector<int>>> plan = {{"changed", {0, 1, 5, 9, 14, 23, 36, 45, 54, 63}}, {"lost", {1, 5, 9, 14, 23, 36, 45, 54, 63}}, {"buffer", {1, 3, 6, 15}}, {"number", {1, 23}}, {"lengths", {0}}};
#endif
    for (auto& p : plan) for (int n : p.second) { Sum t; for (int i = 0; i < runs; i++) trial(p.first, n, t);
        printf("%s,%s,%d,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld,%ld\n", lib, p.first.c_str(), n, t.runs, t.stopped, t.rejected, t.entries, t.wrong, t.lines, t.complete, t.lineAlerts, t.falseLine, t.nextLines, t.nextAlerts); fflush(stdout); }
}
