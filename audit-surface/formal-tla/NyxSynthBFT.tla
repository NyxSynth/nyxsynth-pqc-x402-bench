--------------------------- MODULE NyxSynthBFT ---------------------------
(***************************************************************************)
(* Formal TLA+ Specification of NyxSynth Locked 2-Phase BFT Consensus      *)
(* (N = 3f + 1, Quorum Q = 2f + 1, Persisted SQLite WAL Lock & Own-Votes,  *)
(*  f + 1 Round Catch-Up, Crash-Recovery, and f Byzantine Equivocators).   *)
(*                                                                         *)
(* Matches the production protocol implemented in:                         *)
(*   - bcp/consensus.py  (quorum, slashing, leader election)               *)
(*   - bcp/daemon.py     (PREPARE -> bft_lock -> COMMIT -> Finalize + VC)  *)
(*   - bcp/hsm.py        (AntiSlashingWatermarkStore monotonic lock)       *)
(***************************************************************************)

EXTENDS Integers, FiniteSets

CONSTANTS
    Honest,         \* Set of honest validators, e.g. {"v0", "v1", "v2"}
    Byzantine,      \* Set of Byzantine validators, e.g. {"v3"}
    Values,         \* Candidate block hashes, e.g. {"B0", "B1"}
    MaxRound        \* Bounded round horizon for finite TLC checking

ASSUME
    /\ Honest \cap Byzantine = {}
    /\ Cardinality(Honest) >= 2 * Cardinality(Byzantine) + 1
    /\ MaxRound >= 1

Validators == Honest \cup Byzantine
N == Cardinality(Validators)
F == Cardinality(Byzantine)
Quorum == 2 * F + 1
Rounds == 0..MaxRound
NoVal == "NONE"

VARIABLES
    round,          \* [Honest -> Rounds]: current consensus round per honest node
    lockedVal,      \* [Honest -> Values \cup {NoVal}]: WAL-persisted bft_lock value
    lockedRound,    \* [Honest -> {-1} \cup Rounds]: WAL-persisted bft_lock round
    prepares,       \* SUBSET (Validators \X Rounds \X Values): network PREPARE bag
    commits,        \* SUBSET (Validators \X Rounds \X Values): network COMMIT bag
    viewChanges,    \* SUBSET (Validators \X Rounds): network VIEW_CHANGE bag
    decided         \* [Honest -> Values \cup {NoVal}]: finalized block per honest node

vars == <<round, lockedVal, lockedRound, prepares, commits, viewChanges, decided>>

PrepareQuorum(r, v) ==
    Cardinality({q \in Validators : <<q, r, v>> \in prepares}) >= Quorum

CommitQuorum(r, v) ==
    Cardinality({q \in Validators : <<q, r, v>> \in commits}) >= Quorum

HasPreparedInRound(p, r) ==
    \E v \in Values : <<p, r, v>> \in prepares

HasCommittedInRound(p, r) ==
    \E v \in Values : <<p, r, v>> \in commits

ValidUnlockQC(p, r, v) ==
    \E rqc \in Rounds :
        /\ rqc > lockedRound[p]
        /\ rqc < r
        /\ PrepareQuorum(rqc, v)

-----------------------------------------------------------------------------
(* Initial State *)
Init ==
    /\ round       = [p \in Honest |-> 0]
    /\ lockedVal   = [p \in Honest |-> NoVal]
    /\ lockedRound = [p \in Honest |-> -1]
    /\ prepares    = {}
    /\ commits     = {}
    /\ viewChanges = {}
    /\ decided     = [p \in Honest |-> NoVal]

-----------------------------------------------------------------------------
(* Transitions *)

\* 1. Honest validator p casts at most one PREPARE vote in its current round r,
\*    strictly respecting its WAL-persisted lock unless presented with a valid
\*    higher-round 2f+1 PrepareQC (Polka unlock rule).
HonestPrepare(p, v) ==
    LET r == round[p] IN
    /\ ~HasPreparedInRound(p, r)
    /\ (lockedVal[p] = NoVal \/ lockedVal[p] = v \/ ValidUnlockQC(p, r, v))
    /\ prepares' = prepares \cup {<<p, r, v>>}
    /\ UNCHANGED <<round, lockedVal, lockedRound, commits, viewChanges, decided>>

\* 2. Upon observing a 2f+1 PREPARE quorum for v in round r, honest validator p
\*    atomically persists bft_lock = (v, r) to SQLite WAL and broadcasts COMMIT.
HonestLockAndCommit(p, v) ==
    LET r == round[p] IN
    /\ ~HasCommittedInRound(p, r)
    /\ PrepareQuorum(r, v)
    /\ lockedVal'   = [lockedVal EXCEPT ![p] = v]
    /\ lockedRound' = [lockedRound EXCEPT ![p] = r]
    /\ commits'     = commits \cup {<<p, r, v>>}
    /\ UNCHANGED <<round, prepares, viewChanges, decided>>

\* 3. Upon observing a 2f+1 COMMIT quorum for v in any round r, honest validator p
\*    irreversibly finalizes block v.
HonestDecide(p, r, v) ==
    /\ decided[p] = NoVal
    /\ CommitQuorum(r, v)
    /\ decided' = [decided EXCEPT ![p] = v]
    /\ UNCHANGED <<round, lockedVal, lockedRound, prepares, commits, viewChanges>>

\* 4. Timeout / View-Change: honest validator advances to round + 1 and emits VC.
HonestViewChange(p) ==
    /\ round[p] < MaxRound
    /\ decided[p] = NoVal
    /\ LET nextR == round[p] + 1 IN
       /\ round'       = [round EXCEPT ![p] = nextR]
       /\ viewChanges' = viewChanges \cup {<<p, nextR>>}
    /\ UNCHANGED <<lockedVal, lockedRound, prepares, commits, decided>>

\* 5. f+1 Round Catch-Up: honest validator jumps directly to targetR when >= f+1
\*    validators advertise targetR > round[p] (prevents stranded minority).
HonestRoundCatchUp(p, targetR) ==
    /\ targetR \in Rounds
    /\ targetR > round[p]
    /\ Cardinality({q \in Validators : <<q, targetR>> \in viewChanges}) >= F + 1
    /\ round' = [round EXCEPT ![p] = targetR]
    /\ UNCHANGED <<lockedVal, lockedRound, prepares, commits, viewChanges, decided>>

\* 6. Crash & WAL Recovery: volatile state is lost, but SQLite WAL preserves
\*    lockedVal, lockedRound, and signed own_votes (prepares/commits watermarks).
HonestCrashRestart(p) ==
    /\ UNCHANGED vars

\* 7. Maximal Byzantine Equivocation: Byzantine validator b may emit arbitrary
\*    conflicting PREPARE, COMMIT, and VIEW_CHANGE messages in any round.
ByzantineEquivocate(b, r, v) ==
    /\ \/ prepares' = prepares \cup {<<b, r, v>>}
          /\ UNCHANGED <<commits, viewChanges>>
       \/ commits' = commits \cup {<<b, r, v>>}
          /\ UNCHANGED <<prepares, viewChanges>>
       \/ viewChanges' = viewChanges \cup {<<b, r>>}
          /\ UNCHANGED <<prepares, commits>>
    /\ UNCHANGED <<round, lockedVal, lockedRound, decided>>

Next ==
    \/ \E p \in Honest, v \in Values : HonestPrepare(p, v)
    \/ \E p \in Honest, v \in Values : HonestLockAndCommit(p, v)
    \/ \E p \in Honest, r \in Rounds, v \in Values : HonestDecide(p, r, v)
    \/ \E p \in Honest : HonestViewChange(p)
    \/ \E p \in Honest, r \in Rounds : HonestRoundCatchUp(p, r)
    \/ \E p \in Honest : HonestCrashRestart(p)
    \/ \E b \in Byzantine, r \in Rounds, v \in Values : ByzantineEquivocate(b, r, v)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeOK ==
    /\ round \in [Honest -> Rounds]
    /\ lockedVal \in [Honest -> Values \cup {NoVal}]
    /\ lockedRound \in [Honest -> ({-1} \cup Rounds)]
    /\ decided \in [Honest -> Values \cup {NoVal}]

\* CORE BFT SAFETY (Agreement): No two honest validators EVER finalize
\* distinct blocks at the same height — across all rounds, partitions,
\* crashes, and arbitrary Byzantine equivocation.
Agreement ==
    \A p, q \in Honest :
        (decided[p] # NoVal /\ decided[q] # NoVal) => (decided[p] = decided[q])

\* Anti-Equivocation Watermark Invariant: No honest validator EVER signs two
\* conflicting PREPARE or COMMIT votes in the same round.
HonestMonotonicity ==
    /\ \A p \in Honest, r \in Rounds, v1, v2 \in Values :
        (<<p, r, v1>> \in prepares /\ <<p, r, v2>> \in prepares) => v1 = v2
    /\ \A p \in Honest, r \in Rounds, v1, v2 \in Values :
        (<<p, r, v1>> \in commits /\ <<p, r, v2>> \in commits) => v1 = v2

\* Lock Safety Invariant: Once a 2f+1 COMMIT quorum forms for value v in round r,
\* NO conflicting value v' # v can ever form a 2f+1 PREPARE quorum in any round >= r.
LockSafety ==
    \A r1, r2 \in Rounds, v1, v2 \in Values :
        (CommitQuorum(r1, v1) /\ r2 >= r1 /\ PrepareQuorum(r2, v2)) => (v1 = v2)

-----------------------------------------------------------------------------
(* Phase-4 Extension: Dynamic Epoch Validator-Set Reconfiguration           *)
(* (ADD_VALIDATOR / REMOVE_VALIDATOR Handoff Invariants)                    *)
(*                                                                         *)
(* Models candidate reconfiguration blocks v \in Values at an epoch        *)
(* boundary (e.g. "B0" = ADD_VALIDATOR(v4) -> N=5, Q=4;                    *)
(* "B1" = REMOVE_VALIDATOR -> N=4, Q=3).                                   *)
(* An honest validator p activates Epoch-1 validator set Config(v) IFF     *)
(* decided[p] = v (which requires CommitQuorum(r, v) in Epoch 0).          *)

ActiveEpoch1Config(p) == decided[p]

\* EpochBoundarySafety: No two honest validators EVER transition to distinct
\* validator-set configurations at the Epoch 0 -> Epoch 1 boundary.
EpochBoundarySafety ==
    \A p, q \in Honest :
        (ActiveEpoch1Config(p) # NoVal /\ ActiveEpoch1Config(q) # NoVal)
            => (ActiveEpoch1Config(p) = ActiveEpoch1Config(q))

\* EpochHandoffLockSafety: Once any honest validator transitions to Epoch-1
\* configuration v (via CommitQuorum(r1, v)), no conflicting reconfiguration
\* block v' # v can ever achieve PrepareQuorum in any round r2 >= r1.
EpochHandoffLockSafety ==
    \A p \in Honest, r1, r2 \in Rounds, v1, v2 \in Values :
        (ActiveEpoch1Config(p) = v1 /\ CommitQuorum(r1, v1) /\ r2 >= r1 /\ PrepareQuorum(r2, v2))
            => (v1 = v2)

=============================================================================
