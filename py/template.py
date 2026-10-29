"""
my_attack.py: YOUR attack on the McEliece Lab
==============================================

Click "Run attack" (or press Ctrl+Enter). The lab calls attack(ch) and checks
what you return. Your code runs in your own browser.

What you get in `ch`
--------------------
    ch.n, ch.k, ch.t     codeword length, message length, number of errors
    ch.public_key        list of k ints: the k x n public generator matrix (row i = public_key[i])
    ch.ciphertext        the ciphertext c (an n-bit int)
    ch.ciphertexts       list of ciphertexts (the 'resend' scenario gives you two)
    ch.scenario          'standard', 'resend', 'weak-rng', 'leaky' or 'oracle'
    ch.description       a hint about what's weak in this scenario
    ch.extra             scenario-specific info (e.g. pivot columns for 'leaky')
    ch.oracle            only in 'oracle' scenario: oracle(c) -> True/False (decrypts or not)

Bit convention: bit j of an int (1 << j) is position j.
Encryption was:   c = m * G_pub  XOR  e     where e has exactly t ones.

What to return (any one of these)
---------------------------------
    the message m as an int                      return m
    the message as a bit string (position 0 first) return "0110..."
    {"message": m}
    {"error": e}      the error vector; the lab works out m for you

Useful tools from the lab (import mceliece_lab as ml)
-----------------------------------------------------
    ml.weight(v)                                  number of 1 bits
    ml.vec_mat(m, rows)                           m * matrix
    ml.rref(rows, ncols, col_order, track, max_pivots)   Gaussian elimination over GF(2)
    ml.parity_check_from_generator(G, n)          parity-check matrix H
    ml.is_codeword(v, H)                          True if H * v = 0
    ml.solve_message(G, n, codeword)              m with m * G = codeword
    ml.error_from_seed(seed, n, t)                the weak RNG used in 'weak-rng'
    ml.bits_to_text(m, k)                         message bits -> text ('leaky')
    ml.set_bits(v), ml.bits_to_str(v, n)          handy for printing

Rules of the game
-----------------
    Only use what is in `ch`. Beat the baselines in the "Baselines to beat" box.
    print() works: output appears in the console.
"""

import itertools

import mceliece_lab as ml


def attack(ch):
    print(f"Attacking: {ch}")
    print(f"Hint: {ch.description}")

    # ------------------------------------------------------------------
    # STARTER: brute force. Tries every possible error pattern.
    # Works for levels 0-1, is slow at level 2, hopeless from level 3.
    # Replace this with something smarter!
    # ------------------------------------------------------------------
    H = ml.parity_check_from_generator(ch.public_key, ch.n)
    c = ch.ciphertext
    for positions in itertools.combinations(range(ch.n), ch.t):
        e = 0
        for p in positions:
            e |= 1 << p
        if ml.is_codeword(c ^ e, H):      # c XOR e is a real codeword -> found the errors
            return {"error": e}

    return None   # gave up
