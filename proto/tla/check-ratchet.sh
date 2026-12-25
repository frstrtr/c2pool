#!/bin/sh
# Model-check PathBRatchet.tla (the Path B rules ratchet) with TLC.
#
#   proto/tla/check-ratchet.sh <path/to/tla2tools.jar> [out-dir]
#
# Model values L 4 / GRACE 6 / TIMEOUT 9 / EPOCH_MAX 3 (small CI bounds; about
# 16 minutes on 4 workers, measured on an older model).  Per-PR configs, one verdict line per run:
#   GREEN (no error, the whole space explored, distinct states and depth at
#   or above the floor given on its line):
#                                                G_A_n22 G_S_n22 G_B_n24 G_BS_n24
#                                                P_overlap36_MT
#   controls (the named invariant is violated):  C01 C02 C03 C04b C05 C06 C06b C06d C07
#                                                C07b C07c C07e C09 C10 C10b C11 C12a C12b
#                                                C12c C12c_sa C13 C14
#   control without a reachable activation (no error): C04
#   no error since the next-only tally (no window reaches level 2):
#                                                P_supermajority_A W_sc5
#   no error since a late node remembers the passed vote (no late activation): W_lateact
#   (these four have a floor on their line too, so that a cut space does not pass)
#   finding probes (the encoded text is not the rule, so it stays violated):
#                                                P_strict_A_n22 P_strict_long_T
#                                                P_tipconv_T_adv2 P_overlap28_MS
#                                                R5_B_n24
#   witnesses (the scenario is reachable, so the witness invariant is violated):
#                                                W_rp_A W_rp_MT W_rp_S W_ep2_M W_noattempt
#                                                W_noattempt_own W_noattempt_j W_notopen
#                                                W_splithold W_latejoinhold W_sc3 W_sc4b
#                                                W_sc6 W_sc7 W_sc8 W_sc9 W_sc10
#   witnesses of a joined node's holds:          W_jheld_w0_B W_jheld_w1_B W_jheld_w0w1_B
#                                                W_jheld_w0_MT W_jheld_w1_MT W_jheld_w0w1_MT
#                                                W_jheld_w0w1_A W_jheld_w2_A W_jheld_other_A
#   witness of a joined node's split:            W_joinersplit
# Extended (TLC_LONG=1; about 95 minutes in all on 4 workers, measured on an older model;
# GREEN with floors):
#                                                G_T_adv2_n18 G_M_n38 G_MT_n40; witnesses
#                                                W_sc2 W_jheld_w2w3_M
# Env: TLC_WORKERS (default 4), TLC_HEAP (default 4g), TLC_LONG (default 0).
# Exit status 0 only if every run matches its expectation.
set -eu
JAR=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
OUT=${2:-./tlc-ratchet-out}
WORKERS=${TLC_WORKERS:-4}
HEAP=${TLC_HEAP:-4g}
HERE=$(cd "$(dirname "$0")" && pwd)
MOD=PathBRatchet
mkdir -p "$OUT"; OUT=$(cd "$OUT" && pwd)
FAIL=0

# run <cfg>
run() {
    d="$OUT/$1"; rm -rf "$d"; mkdir -p "$d"
    cp "$HERE/$MOD.tla" "$d/"
    ( cd "$d" && java -Xmx"$HEAP" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC \
        -workers "$WORKERS" -metadir "$d/states" -config "$HERE/$1.cfg" "$MOD.tla" ) \
        > "$OUT/$1.log" 2>&1 < /dev/null || true
    rm -rf "$d"
}

# verdict <log>: TLC's own words for a FAIL line: its first error, or that it
# found none, or "no verdict" when the run was stopped before either.
verdict() {
    s=$(grep -m 1 -E '^Error: |No error has been found' "$1" | cut -c1-160)
    echo " tlc='${s:-no verdict}'"
}

# expect <cfg> <grep pattern>
expect() {
    log="$OUT/$1.log"
    ds=$(grep -o '[0-9,]* distinct states found' "$log" | tail -1 | cut -d' ' -f1)
    said=
    if grep -qE "$2" "$log"; then v=PASS; else v=FAIL; FAIL=1; said=$(verdict "$log"); fi
    echo "$v $1 expect='$2' distinct=${ds:-?}$said log=$log"
}

OK='No error has been found'

# green <cfg> <min distinct> <min depth>: no error, an empty queue at the end,
# and at least <min distinct> distinct states at a depth of at least <min depth>.
green() {
    log="$OUT/$1.log"
    ds=$(sed -n 's/.* \([0-9][0-9]*\) distinct states found, 0 states left on queue.*/\1/p' "$log" | tail -1)
    dp=$(sed -n 's/.*depth of the complete state graph search is \([0-9][0-9]*\).*/\1/p' "$log" | tail -1)
    said=
    if grep -q "$OK" "$log" && [ "${ds:-0}" -ge "$2" ] && [ "${dp:-0}" -ge "$3" ]; then v=PASS; else v=FAIL; FAIL=1; said=$(verdict "$log"); fi
    echo "$v $1 expect='$OK' distinct=${ds:-?}>=$2 depth=${dp:-?}>=$3$said log=$log"
}

# The next-only tally counts a ballot for a later epoch as a no, so the states
# that kept such a ballot apart are gone and these five floors are lower than
# before it.  Shown by three variants of the model: the tally and the three
# other changes since taken out, the old numbers come back exactly; only the
# tally taken out, each run is above its old number; only the tally left in,
# each run is below it.
# The three long GREEN runs (G_T_adv2_n18 G_M_n38 G_MT_n40) carry the numbers
# of the nightly runs of 2026-12-24 and 2026-12-25 on this model: the same on
# both nights, with no state left on the queue.  On the model before it they
# were 47389, 1613127 and 1485356.
run G_A_n22;        green G_A_n22        58765 28
run G_S_n22;        green G_S_n22        58713 28
run G_B_n24;        green G_B_n24        79345 30
run G_BS_n24;       green G_BS_n24       79794 30
run P_overlap36_MT; green P_overlap36_MT 175958 41

run C01_framehold;        expect C01_framehold        'Invariant HoldOnlyOnConfirmedLockIn is violated'
run C02_hellodesc;        expect C02_hellodesc        'Invariant FollowerNeverDiverges is violated'
run C04b_neverreuse_open; expect C04b_neverreuse_open 'Invariant ReProposalOpen is violated'
run C05_tailyes;          expect C05_tailyes          'Invariant NoSpuriousHold is violated'
run C06_r5eimpl;          expect C06_r5eimpl          'Invariant PrefixEImpl is violated'
run C09_norulescur;       expect C09_norulescur       'Invariant JoinerAgreesWithFollower is violated'
run C12a_pendingtally;    expect C12a_pendingtally    'Invariant SameActivation is violated'
run C13_stales;           expect C13_stales           'Invariant RsRootIsFunctionOfChain is violated'
run C03_helloneither;     expect C03_helloneither     'Invariant FollowerNeverDiverges is violated'
run C04_neverreuse;       green C04_neverreuse        1227 25
run C06b_r5eimpl_fnd;     expect C06b_r5eimpl_fnd     'Invariant FollowerNeverDiverges is violated'
run C06d_r5eimpl_sah6;    expect C06d_r5eimpl_sah6    'Invariant NoStrikeAtOrAfterR6Hold is violated'
run C07_r5joiner;         expect C07_r5joiner         'Invariant JoinerAgreesWithFollower is violated'
run C07b_r5joiner_beh;    expect C07b_r5joiner_beh    'Invariant JoinerAgreesBehaviour is violated'
run C07c_r5joiner_h;      expect C07c_r5joiner_h      'Invariant JoinerAgreesH is violated'
run C07e_r5joiner_h_b;    expect C07e_r5joiner_h_b    'Invariant JoinerAgreesH is violated'
run C10_joinerignoress;   expect C10_joinerignoress   'Invariant JoinerAgreesWithFollower is violated'
run C10b_joinerignoress_hb; expect C10b_joinerignoress_hb 'Invariant JoinerAgreesHB is violated'
run C11_foldallcarried;   expect C11_foldallcarried   'Invariant JoinerAgreesWithFollower is violated'
run C12b_pasthact;        expect C12b_pasthact        'Invariant FollowerNeverDiverges is violated'
run C12c_partialwindow;   expect C12c_partialwindow   'Invariant FollowerNeverDiverges is violated'
run C12c_partialwindow_sa; expect C12c_partialwindow_sa 'Invariant ActiveEqualsHoldTrigger is violated'
run C14_stalestate_r5;    expect C14_stalestate_r5    'Invariant RsRootIsFunctionOfChain is violated'

run P_strict_A_n22;       expect P_strict_A_n22       'Invariant NoSpuriousHold is violated'
run P_strict_long_T;      expect P_strict_long_T      'Invariant NoSpuriousHold is violated'
run P_tipconv_T_adv2;     expect P_tipconv_T_adv2     'Invariant NoSpuriousHold is violated'
run P_overlap28_MS;       expect P_overlap28_MS       'Invariant ActiveEqualsHoldTrigger is violated'
run P_supermajority_A;    green P_supermajority_A     581 14
run R5_B_n24;             expect R5_B_n24             'Invariant ActiveEqualsHoldTrigger is violated'

run W_rp_A;               expect W_rp_A               'Invariant RPWitness is violated'
run W_rp_MT;              expect W_rp_MT              'Invariant RPWitness is violated'
run W_noattempt;          expect W_noattempt          'Invariant WNoAttempt is violated'
run W_noattempt_own;      expect W_noattempt_own      'Invariant WNoAttemptOwn is violated'
run W_sc5;                green W_sc5                 143 10
run W_sc10;               expect W_sc10               'Invariant Sc10 is violated'
run W_rp_S;               expect W_rp_S               'Invariant RPWitness is violated'
run W_ep2_M;              expect W_ep2_M              'Invariant WEp2 is violated'
run W_sc3;                expect W_sc3                'Invariant Sc3 is violated'
run W_noattempt_j;        expect W_noattempt_j        'Invariant WNoAttemptJoin is violated'
run W_sc4b;               expect W_sc4b               'Invariant Sc4b is violated'
run W_sc6;                expect W_sc6                'Invariant Sc6 is violated'
run W_sc7;                expect W_sc7                'Invariant Sc7 is violated'
run W_sc8;                expect W_sc8                'Invariant Sc8 is violated'
run W_sc9;                expect W_sc9                'Invariant Sc9 is violated'
run W_notopen;            expect W_notopen            'Invariant WNotOpenHolds is violated'
run W_splithold;          expect W_splithold          'Invariant WSplitHold is violated'
run W_latejoinhold;       expect W_latejoinhold       'Invariant WLateJoinHold is violated'
run W_lateact;            green W_lateact             6614 28
run W_joinersplit;        expect W_joinersplit        'Invariant WJoinerSplit is violated'

run W_jheld_w0_B;         expect W_jheld_w0_B         'Invariant WJoinHeldW0 is violated'
run W_jheld_w1_B;         expect W_jheld_w1_B         'Invariant WJoinHeldW1 is violated'
run W_jheld_w0w1_B;       expect W_jheld_w0w1_B       'Invariant WJoinHeldW0W1 is violated'
run W_jheld_w0_MT;        expect W_jheld_w0_MT        'Invariant WJoinHeldW0 is violated'
run W_jheld_w1_MT;        expect W_jheld_w1_MT        'Invariant WJoinHeldW1 is violated'
run W_jheld_w0w1_MT;      expect W_jheld_w0w1_MT      'Invariant WJoinHeldW0W1 is violated'
run W_jheld_w0w1_A;       expect W_jheld_w0w1_A       'Invariant WJoinHeldW0W1 is violated'
run W_jheld_w2_A;         expect W_jheld_w2_A         'Invariant WJoinHeldW2 is violated'
run W_jheld_other_A;      expect W_jheld_other_A      'Invariant WJoinHeldOther is violated'

if [ "${TLC_LONG:-0}" = 1 ]; then
    run G_T_adv2_n18; green G_T_adv2_n18 36393 23
    run G_M_n38;      green G_M_n38      1124778 44
    run G_MT_n40;     green G_MT_n40     1167454 46
    run W_sc2;        expect W_sc2       'Invariant Sc2 is violated'
    run W_jheld_w2w3_M
    expect W_jheld_w2w3_M 'Invariant WJoinHeldW2W3 is violated'
fi

echo "sha256(tla2tools.jar) $(sha256sum "$JAR" | cut -d' ' -f1)"
exit $FAIL
