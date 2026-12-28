// How many lines reach the collector when coded symbols are lost? One run = one session, M messages sent, each lost with probability p.
//   lib      sendVaultBox and readVaultBox of lib.cpp as they are (10 lines x 3 copies = 30 entries, 90 symbols)
//   model    the same code by index only, with fresh random degrees in every session, for any number of lines
//   uniform  the same with uniform degrees 1..T/2 (the other option in lib.cpp)
//   solve    the symbols of "model" solved by Gaussian elimination instead of peeling
//   single   the code runs over ONE copy of each line, with the same number of messages
//   repeat   no code: every line is simply sent M/n times
#include "lib.hpp"
#include <bitset>
#include <sstream>
typedef std::vector<int> Sym;
static std::mt19937_64 rng;
static double U() { return std::uniform_real_distribution<double>(0, 1)(rng); }

struct Degrees { std::discrete_distribution<int> d; bool uniform; int T;
    Degrees(int T, bool uniform) : uniform(uniform), T(T) { auto p = robust_distribution(T); d = std::discrete_distribution<int>(p.begin(), p.end()); }
    std::default_random_engine fix; bool fixed = false;                  // fixed: the same degree list in every session, as lib.cpp draws it
    int draw() { return fixed ? d(fix) : uniform ? 1 + (int)(rng() % (T / 2)) : d(rng); } };   // number of entries in a symbol
static Sym symbol(int T, int k, std::vector<int>& ix) {
    for (int i = 0; i < k; i++) std::swap(ix[i], ix[i + rng() % (T - i)]);
    return Sym(ix.begin(), ix.begin() + k);
}
static std::vector<char> peel(int T, const std::vector<Sym>& s) {
    std::vector<char> known(T, 0); std::vector<int> left(s.size()); std::vector<std::vector<int>> at(T); std::vector<int> stack;
    for (size_t i = 0; i < s.size(); i++) { left[i] = s[i].size(); for (int e : s[i]) at[e].push_back(i); if (left[i] == 1) stack.push_back(i); }
    while (!stack.empty()) {
        int i = stack.back(); stack.pop_back(); if (left[i] != 1) continue;
        int e = -1; for (int x : s[i]) if (!known[x]) e = x;
        known[e] = 1; for (int j : at[e]) if (--left[j] == 1) stack.push_back(j);
    }
    return known;
}
static std::vector<char> solve(int T, const std::vector<Sym>& s) {     // T <= 320
    typedef std::bitset<320> B; std::vector<B> row(T); std::vector<char> has(T, 0), known(T, 0);
    for (auto& y : s) { B b; for (int e : y) b.set(e);
        for (int t = 0; t < T; t++) if (b[t]) { if (has[t]) b ^= row[t]; else { row[t] = b; has[t] = 1; break; } } }
    for (int t = T - 1; t >= 0; t--) if (has[t]) for (int u = 0; u < t; u++) if (has[u] && row[u][t]) row[u] ^= row[t];
    for (int t = 0; t < T; t++) known[t] = has[t] && row[t].count() == 1;
    return known;
}
struct Tally { long runs = 0, all = 0, lines = 0, entries = 0; };
static void add(Tally& t, const std::vector<char>& k, int n, int R) {   // entry e belongs to line e / R
    int got = 0, ent = 0; for (int l = 0; l < n; l++) { int c = 0; for (int r = 0; r < R; r++) c += k[l * R + r]; got += c > 0; ent += c; }
    t.runs++; t.all += got == n; t.lines += got; t.entries += ent == n * R;
}
static Tally model(const std::string& how, int n, int M, double p, int runs) {
    Tally t; int R = how == "single" || how == "repeat" ? 1 : 3, T = n * R;
    if (how == "repeat") { for (int i = 0; i < runs; i++) { std::vector<char> k(n, 0); for (int m = 0; m < M; m++) if (U() >= p) k[m % n] = 1; add(t, k, n, 1); } return t; }
    Degrees d(T, how == "uniform"); std::vector<int> ix(T); std::iota(ix.begin(), ix.end(), 0);
    d.fixed = how == "fixed";
    for (int i = 0; i < runs; i++) { d.fix = std::default_random_engine(); d.d.reset(); std::vector<Sym> s; for (int m = 0; m < M; m++) { Sym y = symbol(T, m == 0 ? 1 : d.draw(), ix); if (U() >= p) s.push_back(y); }
        add(t, how == "solve" ? solve(T, s) : peel(T, s), n, R); }
    return t;
}
static Tally library(double p, int runs, long& incomplete) {
    Tally t; int T = maxAlerts; CryptoPP::SecByteBlock k((const CryptoPP::byte*)"0123456789abcdef", 16);
    for (int i = 0; i < runs; i++) {
        std::vector<std::string> box, out(T); std::vector<unsigned long> ix(T); std::iota(ix.begin(), ix.end(), 0);
        for (int e = 0; e < T; e++) { char b[40]; snprintf(b, 40, "%05d?sshd: event %04d", e / 3, (int)(rng() % 10000)); box.push_back(encryptAlert(k, k, k, b)); }
        std::vector<vbSymbol> s, r; sendVaultBox(k, k, k, box, ix, s); for (auto& y : s) if (U() >= p) r.push_back(y);
        std::vector<char> known(T, 0); bool ok = true;
        try { readVaultBox(k, k, k, out, r); } catch (const std::runtime_error&) { ok = false; }
        for (int e = 0; e < T; e++) { known[e] = out[e] == box[e]; if (!out[e].empty() && !known[e]) { printf("WRONG DATA\n"); exit(1); } }
        if (ok && std::count(known.begin(), known.end(), 1) < T) incomplete++;
        add(t, known, T / 3, 3);
    }
    return t;
}
int main(int argc, char** argv) {
    std::string part = argv[1]; int seed = atoi(argv[2]), runs = atoi(argv[3]); rng.seed(9000 + seed); srand(9000 + seed);
    if (part == "sweep") {                                              // 90 messages for 10 lines, 900 for 100 lines
        for (int n : {10, 100}) for (int q = 0; q <= 95; q += 5) {
            double p = q / 100.0;
            if (n == 10) { long inc = 0; Tally t = library(p, runs / 2, inc); printf("sweep,lib,10,90,%.2f,%ld,%ld,%ld,%ld,%ld\n", p, t.runs, t.all, t.lines, t.entries, inc); }
            for (std::string how : {"model", "uniform", "solve", "single", "repeat"}) { Tally t = model(how, n, 9 * n, p, runs / (n / 10)); printf("sweep,%s,%d,%d,%.2f,%ld,%ld,%ld,%ld,0\n", how.c_str(), n, 9 * n, p, t.runs, t.all, t.lines, t.entries); }
        }
    } else if (part == "small") {                                       // the size used in the paper: 5 lines, 15 entries, 45 symbols
        for (int n : {2, 5, 20}) for (double p : {0.0, 0.10, 0.25}) for (std::string how : {"model", "uniform", "solve", "single", "repeat"}) {
            Tally t = model(how, n, 9 * n, p, runs); printf("small,%s,%d,%d,%.2f,%ld,%ld,%ld,%ld,0\n", how.c_str(), n, 9 * n, p, t.runs, t.all, t.lines, t.entries); }
    } else if (part == "fixed") {                                       // does the fixed degree list explain why lib and model differ?
        for (double p : {0.0, 0.25, 0.5}) { Tally t = model("fixed", 10, 90, p, runs); printf("fixed,fixed,10,90,%.2f,%ld,%ld,%ld,%ld,0\n", p, t.runs, t.all, t.lines, t.entries); }
    } else {                                                            // fewest messages per line for 99 percent complete sessions
        for (double p : {atof(argv[4])}) for (int n : {10, 30, 100, 300, 1000}) for (std::string how : {"model", "solve", "single", "repeat"}) {
            if (how == "solve" && n > 100) continue;
            int rr = n >= 300 ? runs / 4 : runs, lo = n / 2, hi = n * 40, step = std::max(1, n / 10);                 // steps of a tenth of a message per line
            while (hi - lo > step) { int M = (lo + hi) / 2 / step * step; if (M <= lo) M = lo + step; if (M >= hi) break; Tally t = model(how, n, M, p, rr); if (t.all >= 0.99 * t.runs) hi = M; else lo = M; }
            Tally t = model(how, n, hi, p, rr); printf("need,%s,%d,%d,%.2f,%ld,%ld,%ld,%ld,0\n", how.c_str(), n, hi, p, t.runs, t.all, t.lines, t.entries); fflush(stdout);
        }
    }
}
