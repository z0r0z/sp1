// The two KoalaBear hints the circuit's witness solver calls (crates/recursion/gnark-ffi/src/koalabear.rs supplies them when the
// Go code is linked into the Rust prover): the inverse in F_p, p = 2^31 - 2^24 + 1, and the i-th coefficient of the inverse in
// F_p[x]/(x^4 - 3) (Plonky3's BinomialExtensionField<KoalaBear, 4>). Used here only to check the template witness and to prove.
#include <stdint.h>
#define P 2130706433ULL
static uint64_t mulm(uint64_t a, uint64_t b) { return (a * b) % P; }
static uint64_t powm(uint64_t a, uint64_t e) { uint64_t r = 1; a %= P; while (e) { if (e & 1) r = mulm(r, a); a = mulm(a, a); e >>= 1; } return r; }
uint32_t koalabearinv(uint32_t a) { return (uint32_t)powm(a % P, P - 2); }
uint32_t koalabearextinv(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t i) {
	uint64_t col[4] = {a % P, b % P, c % P, d % P}, M[4][5];
	for (int j = 0; j < 4; j++) { // column j: the element times x^j
		for (int r = 0; r < 4; r++) M[r][j] = col[r];
		uint64_t top = col[3];
		col[3] = col[2]; col[2] = col[1]; col[1] = col[0]; col[0] = mulm(top, 3);
	}
	for (int r = 0; r < 4; r++) M[r][4] = (r == 0);
	for (int k = 0; k < 4; k++) {
		int piv = -1;
		for (int r = k; r < 4; r++) if (M[r][k]) { piv = r; break; }
		if (piv < 0) return 0;
		if (piv != k) for (int j = 0; j < 5; j++) { uint64_t t = M[k][j]; M[k][j] = M[piv][j]; M[piv][j] = t; }
		uint64_t inv = powm(M[k][k], P - 2);
		for (int j = 0; j < 5; j++) M[k][j] = mulm(M[k][j], inv);
		for (int r = 0; r < 4; r++) if (r != k && M[r][k]) { uint64_t f = M[r][k]; for (int j = 0; j < 5; j++) M[r][j] = (M[r][j] + P - mulm(f, M[k][j])) % P; }
	}
	return (uint32_t)M[i][4];
}
