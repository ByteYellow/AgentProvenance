# Beyond Process Trees: Understanding the Observability Boundaries of AI Agent Execution Attribution

### Abstract

Two concurrent tools read the same configuration file. A kernel observer sees both opens, their threads, arguments and results. Which read belongs to which tool? We study this question at the point where a logical request becomes physical work. We define a family of observation functions, exhibit two assignments with the same observable trace, and test five interventions on Linux ARM64. In a held-descriptor experiment on Node.js 24, lifecycle windows recovered 241 of 528 opens; adding asynchronous submission context recovered 259. Following a submitted work item into its worker recovered 528, as did process isolation. The two strongest configurations used 1.78 and 33.55 times the CPU of the uninstrumented fixture, respectively. The result transfers to a second Node build and a resident IPC worker under explicit conditions.

We separately re-evaluate twenty historical coding-agent executions. Of 12,248 operations with an independent call label, 5,224 paired with stored evidence. A readback of the same records correctly assigned 4,791 operations to calls: 91.71% conditional on pairing but 39.12% end to end. Most concrete predictions lacked independent call labels. Building on that diagnosis, we evaluate a balanced default profile (`d07e095`) on Linux ARM64 across a live 60-session three-arm contrast (`Q01–Q20`) and a 40-session held-out SWE-bench Verified cohort (`P01–P40`, build `acd0077`): on `Q01–Q20` the balanced default raises end-to-end call recall to 85.93% (90.05% seat mean, 97.11% Run) with paired median CPU 0.956× (Codex) and 1.022× (Claude Code) of release with zero wrong assignments among checkable predictions; on the unseen `P01–P40` cohort it achieves 99.72% conditional call recall (24,965/25,036), 97.73% end-to-end call recall (99.10% Run) across the 34 sessions that do not saturate the 16 MiB ordinary-read budget, zero known wrong assignments, and zero kernel ring loss. A shared queue, a missing dispatch edge, and an absent oracle require different remedies. We report their costs and supply an offline rescore package.

### 1  The problem

An operator sees that a process opened a credential file while two tools were active. A process tree can place the process in a workload. A transcript can list the requests. Assigning the open to a particular request determines which execution to investigate. Returning a single owner from an underdetermined trace can implicate the wrong tool. Withholding every answer avoids that error at the cost of usefulness.

We ask four questions. **RQ1:** When are owners indistinguishable? **RQ2:** What additional signal resolves ambiguous work in the observed execution models? **RQ3:** Does that signal survive a runtime change and a long-lived service? **RQ4:** How much attribution survives realistic capture budgets, and at what cost?

Our contribution is a testable criterion for distinguishing candidate owners, a measurement design with a hidden return channel, and a decomposition of field losses. We report the outcomes of coding tools, not an inference about the intentions of the person or the model.

## 02 From a call to an effect

### 2.1  Units and claims

A Run is the task boundary. A call is identified by Run, session and native call ID; an attempt adds an executor receipt and a sequence within that call. A launch is a concrete process lifetime. A single attempt may start multiple programs. A descriptor observed on a thread is an effect of that process; calling it a consequence of a specific request requires an additional witness.

We model each hop with three independent coordinates: execution mechanism, invocation transport and location. A process, an in-process routine and a persistent executor can all be reached locally or through a service. The following names describe recurring hops rather than mutually exclusive client categories.

| Hop | Boundary crossed | Discriminating evidence |
|:---|:---|:---|
| T1 | Dedicated child | Launch receipt plus process generation |
| T2 | In-process work | Identity at submission and execution |
| T3 | Resident executor | Request lifetime plus worker handoff |
| T4 | Service or MCP | Channel generation and request ID |
| T5 | Remote execution | Bound target, generation and receipt |
| T6 | Provider execution | Scoped provider statement |

A remote notebook can traverse T4, T5, T3 and T1. The client may independently observe transport while the far-side operation remains provider-attested. A transport signature authenticates a record under a trusted key; it cannot create the missing execution witness.

### 2.2  Relation to earlier work

BEEP partitions a long-running process into execution units [1]. OmegaLog links application and system events [2]. Pivot Tracing transports context across happened-before relations [3], while TraceWeaver reconstructs request paths under timing and application constraints [4]. We ask which permutations of owners those constraints still admit.

AgentSight combines lineage, timing and argument matching [5,6]. AgentPProf attributes resources to semantic operations [7]; Agent-Warden tracks process and regular-file state [8]. These are useful observation surfaces with different targets. We hold application identity fixed, vary the handoff signal and grade the owner of a specific operation. The four historical arms are ablations within one system, not measured scores for those projects.

### 2.3  What constitutes an error?

A trace may correctly identify the Run while naming the wrong call. We count this as a Run hit and a call error. Starting two child processes under the same call does not identify a retry: an executor must have started a new attempt. These distinctions let an operator ask how much of a path survives before assigning responsibility.

## 03 When two answers look identical

### 3.1  Observation model

Let $w$ be a complete execution world containing a dispatch relation, a kernel trace and private return receipts. The true owner of target operation $e$ is $Y_w(e)$. At level $j$ the resolver sees only $O_j(w)$; an oracle checks the independently witnessed owner afterwards. For a feasible observation $o$ define

$$S_j(e,o)=\{Y_w(e): w\in\mathcal{W},\ O_j(w)=o\}.$$

The set of admissible worlds includes the execution contract: for example, whether a worker can take work from either of two queued requests. A safe resolver names an owner only if all admissible assignments agree. A set of candidates, a conflict and absence of evidence are distinct abstentions. A product seeing one candidate in an incomplete trace has not established that the feasible set is a singleton.

### 3.2  Indistinguishability result (RQ1)

**Proposition.** If worlds $u$ and $v$ yield the same observable bytes but disagree on the owner of $e$, no deterministic function of those bytes can be both total and correct on the pair. Under a uniform prior on the pair a randomized resolver forced to choose between the two owners has success at most $1/2$.

**Proof.** A deterministic function has the same value on equal inputs. It disagrees with at least one truth. For a randomized function the distribution on outputs is also identical. If it assigns the two owners probabilities $p$ and $q$, average success is $(p+q)/2\leq1/2$. A zero-error partial function must abstain on that equivalence class. The argument extends to $m$ equiprobable feasible owners with bound $1/m$.

### 3.3  A constructive witness

A and B both request the same file. Both hooks open at tick 10, submissions occur at 11 and 14, workers take work at 20 and 21, opens occur at 30 and 31, and both hooks close at 60. Exchange only which request each worker takes. Even with the two distinct submission times the assignment remains ambiguous. Recording which work item was actually consumed distinguishes the worlds; unique process aliases do too.

Our executable counterfactual checks equality of the serialized observations at L0 through L2 and inequality at L3 and L4. It is an existence proof. A physical scheduler need not replay identical timestamps, and the bound is not a prediction of the fraction of field operations that will be ambiguous.

## 04 Measurement and ground truth

### 4.1  Separation of duties

We retain four layers: independently witnessed operations, observations emitted by the sensor, strict pairings, and frozen owner predictions. Receipt-only truth never enters a resolver. An entry can establish an attempted operation even when the effect or return remains unknown. Multiple possible pairings receive no credit; failure to find a pair stays in the end-to-end denominator.

For $N$ independently labelable operations let $P$ have a strict pair, $C$ a supported correct owner, $W$ a verified wrong owner and $U$ a concrete prediction without an independent answer. We report $P/N$, $C/P$ and $C/N$ separately. Within the independently checkable subset, precision is $C/(C+W)$; the fraction of commitments checked is $(C+W)/(C+W+U)$. Empty denominators are undefined. We keep unknowns even if the answer seems obvious to a reader.

### 4.2  Instruments

On Linux ARM64 kernel 6.8.0-149-generic we collected direct monotonic times at tracer entry and exit stops and checked them against program-side brackets. Printed start time plus duration can drift across a short syscall. We held the historical release and candidate sensors fixed, alternating the order AB, BA, A, B, BA, AB. Each of six trials issued 32 operations in each of five classes. Dual-sensor trials contribute two opportunities for one physical event.

| Bracket agreement | Open | Exec | Connect | Rename | Unlink |
|:---|---:|---:|---:|---:|---:|
| Reconstructed | 317 | 319 | 2 | 308 | 301 |
| Direct monotonic | 320 | 320 | 320 | 320 | 320 |

There were 960 physical operations. Direct stops agreed on 1,600 of 1,600 checks, up from 1,247; 318 of the 353 misses were loopback connections. Rename and unlink have entry evidence only in this test. Clock calibration identifies a measurement error without changing any earlier labels. The six runs, not the individual checks, are the independent order units.

### 4.3  Experimental units

We resample the sixteen historical issues with replacement, retaining both clients wherever crossed, using the same 10,000 draws for paired contrasts (seed 20261207). We report percentile intervals. Synthetic comparisons preserve matched blocks. A degenerate interval records the outcomes observed in those blocks, not a population error guarantee.

An eligible strict pair must agree on the available process lifetime, operation, object, compatible result and time bracket. We preserve unknown results when the sensor provides entry only. The product's candidate distribution is frozen before reading the test labels. Changing an association rule may change the prediction for an observed line, but cannot add a pair for an absent line.

## 05 Historical coding-agent executions

### 5.1  A paired comparison

A prior development study replayed 40 native sessions; 2,617 of its 33,343 call-labelled operations had strict pairs. We use those observations as design history only. The present diagnostic cohort consists of twenty previously registered public-issue executions on sixteen issues, ten per client. The historical registration records the Codex app server, Claude Code CLI and the same model identifier (gpt-6-luna). The units are execution effects, not solved benchmark issues.

Two sensors observed the same task. We apply two generations of association to each stream; a fifth column re-reads the enhanced stream with the final build. For each case we verify the freeze, pass only registered public inputs into a temporary ARM64 store, then lock all twenty outputs before scoring. The three unaffected controls must reproduce their original ledger digests. The fourth must preserve every witness, match status and paired sensor line.

| Correct operations | Release | Capture | Link | Both | Readback |
|:---|---:|---:|---:|---:|---:|
| Codex / 6,663 | 234 | 786 | 457 | 3,502 | 4,322 |
| Claude Code / 5,585 | 36 | 459 | 46 | 469 | 469 |
| Pooled / 12,248 | 270 | 1,245 | 503 | 3,971 | 4,791 |

Both changes together improved end-to-end recall over release by 30.22 percentage points (95% interval 12.72 to 57.56). Re-reading added 6.69 points (1.21 to 16.70). The 820 additional hits reproduce a whitespace fix already present in the development baseline. New live commitments cannot reconstruct historic bytes.

![Figure 1. Each bar covers all call-labelled operations. Unmatched operations are split by whether competing matches exist.](loss.png)

Only 5,224 operations paired. Of the remainder, 6,451 were unobserved and 573 had uncertain alignment. Of the paired cases, 433 were abstentions and 4,791 correct. At fixed pairings even perfect association would recover at most 42.65% end to end. Section 7.4 reports the subsequent 60-seat live contrast and 40-seat held-out validation of the balanced default.

## 06 Interpreting the denominator

### 6.1  Conditional and end-to-end outcomes

| Readback measure | Codex | Claude Code |
|:---|---:|---:|
| Run, all target events | 29,444 / 40,052 | 49,596 / 99,921 |
| Call given pair | 4,322 / 4,564 | 469 / 660 |
| Call end to end | 64.87% | 8.40% |
| 95% issue interval | 56.13% to 73.32% | 0.86% to 64.19% |
| Physical launch | 3,512 / 6,663 | 98 / 5,585 |
| Exec / non-loopback connect | 302 / 304; 12 / 28 | 24 / 69; no labels |
| Rename, unlink or truncate | 92 / 107 | 8 / 37 |
| Open with write intent | 102 / 109 | 14 / 49 |
| Behaviors with any hit | 3,996 / 6,090 | 413 / 5,416 |
| Calls: any / complete | 175 / 120 of 175 | 17 / 5 of 51 |

A behavior collapses repeated operations within a call and launch by operation class, target, destination and outcome. Unknown paths stay distinct. A write-intent open does not establish changed bytes. A non-loopback attempt does not establish public egress. Paired outside operations yielded zero Run admissions (0/2,250 and 0/1,496); the full outside populations were 14,714 and 11,539. The unmatched 22,507 merit separate review.

### 6.2  Selection and concentration

Of 139,973 target operations, 6,714 have a shell receipt and 5,534 a foreground-child witness. **All 12,248 are T1.** The historical cohort supplies no T2 or T3 call-level denominator. Of 26,872 definite call assignments, 4,791 were checkable, all correct. Assigning all unchecked predictions first to errors and then to correct owners yields the identification interval 17.83% to 100%. It is not a confidence interval.

The pooled 39.12% (95% interval 16.89% to 69.48%) becomes 47.64% with equal session weight or 51.75% with equal issue weight. Removing one issue at a time yields 35.36% to 63.13%. Q14 alone accounts for 4,667 known operations. Omitting it for sensitivity only raises the Claude Code estimate to 464/918 (50.54%). We retain it in every primary comparison.

### 6.3  Reach of a 90% target

In the historical readback, all ten Codex sessions and seven of ten Claude Code sessions had at least one credited call effect, but none reached 90% end to end; resolving every paired event would still require 1,433 Codex and 4,367 Claude Code additional pairings. In the new live acquisitions, `d07e095` reached 90.05% seat-mean call recall on `Q01–Q20` (Codex 94.46%, Claude Code 85.64%) and 97.73% end-to-end call recall across the 34/40 non-budget-saturated held-out seats (Codex 98.53%, Claude Code 95.65%). Repeat-read throttling and the 16 MiB ordinary-read budget remove observations. A separate loss is abstention after pairing (Sec. 12.1). Unverified commitments (22,081 in historical readback, 34,725 in `Q01–Q20` default and 73,033 in `P01–P40`) require separate precision estimates.

## 07 A process tree needs a receipt

### 7.1  Diagnosing T1 (RQ2)

We inspected the historical exceptions before implementing new controls. In Claude Code Q09 all 28 paired operations were unresolved. Of those, 27 belonged to a foreground child. In Q12, 38 of 48 abstentions had the same failure mode: the capture path stopped at byte 31 of a longer argument. A matching prefix admits multiple commands. In contrast, Q14 lost 4,654 operations before attribution: 3,117 directory opens, 1,506 missing paths and 31 other successes. The 16 MiB retention budget ran out by 13.786 s. More precise matching cannot recover these entries.

In Codex Q17 a later execution modification invalidated the acceptance of start 13. Its remaining 51 operations lack a valid launch claim. In Q19 all 191 abstentions came from start 23. Sixteen dedicated channels were kept alive; subsequent starts could use shared execution. A terminal handle is weaker than a dispatch receipt. Reusing a route on process exit risks confusion with a still-addressable terminal. A retirement acknowledgement would make safe reuse possible.

### 7.2  Interventions

An opt-in Linux collector commits to the complete installed argument vector within a bounded image and checks parent generation via monotonic birth. Pairing four foreground commands with four counterexamples (prefix collisions, excessive length, foreign cgroup) raised correct links from 0/4 to 4/4 with zero false claims. A digest of predictable arguments remains opt-in, a shared cgroup provides scope only, and an HTTP/2 stream without a captured body receives no body credit.

### 7.3  Retrying is a separate event

Across 24 blocks, 48 scripted calls caused 84 real launches including 36 retries. Scope recovered the Run for all 168 target observations; call receipts recovered all launches but zero retry ordinals. Adding an explicit attempt record resolved all 36 retries and their 72 observations, with zero outside admissions (0/48) and no duplicate credit on a re-imported exec row; field retry recall remains undefined. A producer can expose one stable attempt identifier per retry without modifying descendants, while concurrent attempts sharing a worker return to the handoff problem.

### 7.4  Live balanced default and 40-seat held-out validation

| Live ARM64 (40/8 cap, 0 wrong, 0 ext FP, 0 drop) | Run pool/mean | Call e2e/mean | Call `C/P` | File mut. |
|:---|---:|---:|---:|---:|
| `Q01–Q20` release (20 seats) | 4.14%/5.03% | 2.85%/7.61% | 34.63% | 20.9%/35.8% |
| `Q01–Q20` balanced `d07e095` (20) | 97.11%/97.74% | 85.93%/90.05% | 98.12% | 98.4%/99.1% |
| `P01–P40` held-out `acd0077` (40, 32 unseen) | 73.28%/93.64% | 49.71%/79.50% | **99.72%** | **99.96%/100%** |

Separate from Sec. 5.1: `Q01–Q20` Codex `exec`/`connect` hit 100% (`Q01` misses: 0.1–1 ms repeat throttling; 97.16% Call ex-repeats). On `P01–P40`, 34/40 unsaturated seats hit 99.10% Run / 97.73% Call; 6 large repos hit the 16 MiB cap (95,779 excluded) while `file_mutation` (3,556/3,557) and `connect` (40/40) stayed intact.

## 08 Following work across threads

### 8.1  Design

Each of twelve matched blocks rotates six conditions, including a probe-free control. A fresh Node process submits two requests in randomized order in each of 24 waves to a two-thread pool. We vary identical versus distinct paths, occupied workers, nested async scopes, missing files and cancellation. A second process shares the cgroup and opens the same target. Of 576 requests per level, 48 abort before dispatch; 528 reach openat, including 48 failures.

L0 observes kernel scope. L1 adds pre/post hooks and declared targets. L2 adds AsyncLocalStorage at submission [9]. Unique interval candidates are counted as inferences. L3 also records work submission, worker entry and return using native markers and uprobes [10,11]. L4 starts one process per request and records its launch. Hooks model a contract rather than a specific vendor client.

The callback closure privately holds successful descriptors open. After predictions are frozen, the scorer joins PID and returned descriptor. A unique missing path and errno identify the failed open in its wave. Neither the request pointer nor a guessed thread supplies truth.

![Figure 2. Call recall on held descriptors. The final row isolates the ordinary same-file case. CPU includes observer startup; L4 changes the execution model.](ladder.png)

### 8.2  A sufficient signal in this path (RQ2)

For Node 24, L1 and L2 recovered 241 and 259 opens, respectively. On identical paths they recovered 2 and 12 of 96. At L3 the pending key is process plus work address, with a new generation per submission. A second live instance is rejected. Worker entry consumes the generation; return clears the thread binding. An owner must also be compatible with the declared target and interval. All 528 paired despite 492 pointer reuses. L4 tied L3. There were no wrong assertions or admissions among 288 outside operations per level. L0 abstained throughout: it had no logical identifiers.

Relative CPU medians for L0 through L4 were 1.49, 1.66, 1.66, 1.78 and 33.55. For L3 and L4 the block intervals were 1.58–1.91 and 32.32–34.30. The corresponding p95 wave latency ratios were 1.05 and 25.86. L3 therefore dominates this cold isolation strategy on measured cost at equal coverage.

## 09 What transfers to another runtime?

### 9.1  Two versions, one library (RQ3)

Both official Linux ARM64 distributions, Node 24.23.0 and 26.14.0, use libuv 1.52.1. The second held-descriptor experiment recovered 0, 242, 250, 528 and 528 owners across L0 to L4. There were 563 pointer reuses at L3. The worker dispatch instruction and the register containing the function target differed. A file offset derived for one image should never be copied to the other.

We then switched from held opens to whole-file callbacks. These callbacks return data, not a retained descriptor. The following are route diagnostics across six blocks of 48 reads, not independently scored ownership outcomes.

| Whole-file route | Dispatches | Submits seen | Opens | Linked opens |
|:---|---:|---:|---:|---:|
| Node 24, original | 1,152 | 1,152 | 288 | 288 |
| Node 26, original | 288 | 0 | 288 | 0 |
| Node 26, outer queue | 288 | 288 | 288 | 288 |

Node 26 batches the read into one outer job. In this build the queue routine enqueues directly, bypassing the original submit site. Computing the embedded work offset from the exact headers (88 bytes here) and observing that queue restores the link. With ring I/O requested both builds still produced 288 openat entries. Node 24 tried the observed ring path and fell back; Node 26 did not enter that function. A submission with no worker remains outside the experiment.

### 9.2  A resident executor

One long-lived child receives pairs of messages on a shared channel. The controller assigns separate one-outstanding reply pipes independently of submission order. Replies contain PID, descriptor and time, not a request label. In ten blocks of 48 pairs, L0 to L3 recovered 0, 12, 42 and 960 of 960 same-file opens. There were 940 pointer reuses at L3 and no false admissions among 480 outside events per level. L3 CPU and p95 wave latency were 1.59 and 1.26 times control. The additional assumption is an observable handoff at the IPC boundary. Without it, worker tracking starts too late.

### 9.3  Conditions for transferring a probe

The invariant is a one-to-one handoff, not a symbol name. A transferable probe must identify the current image and request layout, witness queue admission, observe one consumption of that generation, and delimit the lifetime in which worker operations count. If a new implementation batches unrelated requests into one job, that job becomes a scope rather than an owner.

## 10 Retaining evidence under load

### 10.1  Separating protection from compression

A protected operation can be lost before a userspace priority queue sees it. C0 uses the legacy scoped path. C1 partitions kernel rings, consumption queues and retention budgets. C2 adds independently decodable, dictionary-compressed event frames on top of C1. C3 additionally coalesces repeats and is intentionally lossy. The design trades spare capacity between lanes for protection against competing traffic. Saturation within the protected lane is still possible.

We used four matched blocks, 16,384 total queue slots and two total kernel ring sizes. Each block interleaves 24 bursts of 1,200 directory, missing and regular opens with 25 sets of six critical actions. These are a process launch, a synthetic sensitive read, a write open, rename, unlink and a connection to a private peer. An independent program bracket determines credit at most once per action. We count image transition, entry and result separately.

![Figure 3. Pressure experiment, second registration. Left: critical observations under tight rings. Middle and right: ordinary detail and scoped output at full capacity.](budget.png)

### 10.2  Where the events went (RQ4)

At 1 MiB C0 observed 331 of 600 critical actions, including just 31 sensitive reads and 32 write opens. C1 and C2 each observed 600. At 64 MiB all three recovered 600: 300 with results, 100 exec transitions and 200 entry-only observations. With the larger rings C2 increased ordinary detail from 56,964 to 96,366. The remaining 18,834 exclusions consisted of 11,264 count-limit and 7,570 failed-lookup byte-limit decisions.

In a previous registration C2 retained 63,980 ordinary records. The follow-up avoids redundant generic notifications only when both potential consumers are inactive and the read is safely classified. We keep both series separate. C2 used 52.03 MB versus 83.88 MB for C0. Externally decoding each retained frame distinguishes compact encoding from sampling. C3 retained only 24 ordinary details. Paired CPU during saturation was 20.77 times probe-free for C0 and 27.76 for C2. Compression reduced retained bytes, not the cost of transporting each record. A forced interruption test retained complete frames once and accounted separately for a partial last line.

## 11 Which costs belong to which claim?

### 11.1  A second, unsaturated crossover

Twelve balanced blocks rotated six conditions on the same workload: compile 24 files over 64 passes, start twelve children and make sixteen loopback connections. CPU covers the worker, its children and the sensor lifetime; wall time covers the worker. The table reports medians of within-block ratios.

| Sensor | CPU vs release | 95% block interval | Bytes vs release |
|:---|---:|---:|---:|
| Current light | 0.911 | 0.839 to 1.011 | 1.000 |
| C0 | 1.451 | 1.344 to 1.596 | 30.269 |
| C1 | 1.666 | 1.446 to 1.846 | 30.272 |
| C2 | 1.856 | 1.684 to 1.946 | 11.451 |
| **Balanced default (`d07e095`)** | **1.003** | **0.960 to 1.068** | **1.548** |

Light modes omit the scoped stream; including startup and drain, the new light mode used 5.26× uninstrumented CPU on a 51 ms control. C2 emitted 18,432 frames at 37.83% of C0 bytes and 119.85% of C0 CPU. The balanced default combined repeat-read throttling with lossless batching, met both median gates and retained 600/600 critical events under 1 MiB pressure. On the 60 live `Q01–Q20` runs, paired median CPU vs release was 0.956× (0.950× combined) for Codex and 1.022× (1.000× combined) for Claude Code. Their byte ratios were 2.643× and 3.385× (medians 8.60 MB and 8.00 MB); release dropped over 95% of ordinary workspace reads.

### 11.2  Repeated evidence processing

On macOS ARM64 (M1 Pro, Go 1.26.11), reusing a read-only graph with isolated derivations cut median time for 36 views over 22,714 edges from 616 to 387 ms (ABBA BAAB); allocations fell from 459 to 254 MB. Reuse after authorization and masking cut 433 directed comparisons from 227 to 23 ms and 72 to 12 MB. Ordered outputs matched.

An artifact-version index cut one twelve-example export from 571.56 to 39.52 s with identical files; peak RSS rose from 188 to 218 MB. Fresh-import times were 585.29 and 46.19 s. Session filtering precedes graph derivation; comparers remain isolated by recipient and redaction policy.

### 11.3  Fixed-budget scan after unsealing

At fixed 16 and 4 MiB budgets, the A/B/B/A encoding trial increased ENOENT retention from 2,353/12,288 (19.15%, `acd0077d`) to 12,288/12,288 (`d0e76598`) per run. In a separate A/B/C/C/B/A trial, four workers in a generated 512-package repository made 36,864 successful opens and 12,288 misses per run. Witnesses matched PID, path, return value and syscall interval. One read slot, short v1 batches and four LRU read slots retained **89.67%, 93.56% and 100%** of opens. Every run retained all misses. These are retention rates; Sec. 7.4 reports call recall.

On the separate wire13 workload, the median C/release ratios over 12 paired blocks were **0.970× CPU** (95% bootstrap interval 0.941–1.084×) and **1.500× output bytes**. Its 1 MiB flood retained 600/600 critical events.

## 12 Implications and limitations

### 12.1  What a reader can rely on

Each hop retains its source, references, verification state and rule version. An independent checked observation can be verified; a checked executor receipt can bind. Harness, provider, model and derived claims remain at most inferences. The weakest supported hop limits a chain. Gaps, multiple assignments and conflicting identities remain distinct. This is an ordering of claims, not a product of estimated probabilities.

The implementation exposes eight diagnostics: missing identity, shared worker, missing dispatch receipt, competing candidates, lifecycle conflict, uncertain clocks, exhausted capture budget and degraded telemetry. Build `acd0077` additionally ships fail-closed in-process file attribution (T2, `claude_inprocess_file/v1`) and a generic resident-executor contract (T3, `resident_executor/v1`), kept strictly separated from the T1-only ground-truth scorer. A selection can hide the reference needed for a claim. Readers should inspect the evidence available in that selection. Trust in a signer is a recipient decision.

Among the 145 independently labeled Claude process executions in P01–P40, all paired, 95 had the correct call and 87 the correct launch. All 50 call misses were Run-only; 8 more had the right call but no launch claim. In a later ARM64 controlled-executor fixture (`ffc0334`), the start record and kernel fork agreed for two overlapping identical Bash commands and both attempts of one failure/retry. Removing the fork at the recipient made launch ownership unknown; Run attribution remained bound.

### 12.2  Bias and scope

The same structural clues that enable an independent label can favor the resolver. For the original combined arm we prepared blinded cards in 157 strata: 231 of 22,073 unchecked claims, 224 of 22,507 unmatched outside operations, and 55 of 3,971 controls. Two reviewers must lock decisions independently. Population estimates require stratum weights and explicit unknown bounds. The readback has 22,081 unchecked claims, a different frame. In the sample 247 call cards have no direct receipt and 181 external cards have no candidate. At least 428 of 510 require a new independent witness or an unknown rating. No reviewed estimates are included.

The historical tasks are a small, model-specific sample. Even concurrent calls need not issue simultaneous syscalls. In 60 earlier controlled sessions over twenty seeds at three concurrency levels, instantaneous connection collisions occurred in 14/80 cases at two workers and 10/80 at four. The paired difference was -5 points (95% interval -17.5 to +10). Scheduling is a possible explanation, not a measured mechanism.

We assume trusted lab instrumentation and operating system. A hostile kernel, fabricated runtime markers, unobservable remote work or descriptor reuse outside the holding protocol require new evidence. A blocked or unsupported path must remain visible in reporting.

### 12.3  Conclusion

A finer clock can recover a pairing; an observed handoff distinguishes otherwise identical requests. In our fixture this was cheaper than cold process isolation. Missing observations dominate historical losses overall, while the Claude process subset lost recall after pairing. We observed zero wrong attributions among checkable commitments in the registered cohorts. The separate wire13 trial measures CPU and flood retention; task replay and blinded audits address generalization.

## 13 References and artifact guide

### 13.1  Research and implementations

[1] K. H. Lee, X. Zhang and D. Xu. [High Accuracy Attack Provenance via Binary-based Execution Partition](https://www.ndss-symposium.org/ndss2013/ndss-2013-programme/high-accuracy-attack-provenance-binary-based-execution-partition/). NDSS, 2013.

[2] W. U. Hassan et al. [OmegaLog: High-Fidelity Attack Investigation via Transparent Multi-layer Log Analysis](https://www.ndss-symposium.org/wp-content/uploads/2020/02/24270.pdf). NDSS, 2020.

[3] J. Mace, R. Roelke and R. Fonseca. [Pivot Tracing: Dynamic Causal Monitoring for Distributed Systems](https://cs.brown.edu/people/rfonseca/pubs/mace15pivot.pdf). SOSP, 2015.

[4] S. Ashok et al. [TraceWeaver: Distributed Request Tracing for Microservices Without Application Modification](https://doi.org/10.1145/3651890.3672254). SIGCOMM, 2024.

[5] Y. Zheng et al. [AgentSight: System-Level Observability for AI Agents Using eBPF](https://arxiv.org/abs/2508.02736). arXiv:2508.02736.

[6] AgentSight. [Multi-signal correlator, revision 23cb283](https://github.com/eunomia-bpf/agentsight/blob/23cb283e46260e5aef9f8dc1d197f4b23d8ca2ed/script/multi_signal_correlator.py#L215). Implementation examined with [5].

[7] Y. Zheng et al. [AgentPProf: Semantic Profiler for Long Horizon AI Agents](https://arxiv.org/abs/2609.20301). arXiv:2609.20301.

[8] D. Cui et al. [Agent-Warden: eBPF-Based Kernel-Native Process-File Provenance Tracking for LLM Agents](https://arxiv.org/abs/2609.38245). arXiv:2609.38245.

[9] Node.js. [Asynchronous context tracking](https://nodejs.org/api/async_context.html).

[10] libuv. [Thread pool](https://docs.libuv.org/en/v1.x/threadpool.html); [worker dispatch in 1.52.1](https://github.com/libuv/libuv/blob/v1.52.1/src/threadpool.c#L113).

[11] Linux kernel. [Uprobe tracer](https://www.kernel.org/doc/html/latest/trace/uprobetracer.html); [BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html).

### 13.2  Reproduction

The release, development, prior final, balanced default, and held-out builds are `db07d69`, `1d5f359`, `a9cc7a7`, `d07e095`, and `acd0077`. Each experiment records its own build. Extract the rescore archive, authenticate its manifest digest against the separately delivered value and run `reproduce.py` in isolated Python with a fresh output directory and that digest. The program regrades pseudonymous operation records and checks registered experiment inputs. Use `metrics.json` to rebuild all three plots. The new 60-session live contrast (`plan.json` `5a1a4b19...`) and 40-session held-out cohort (`queue.json` `3129d4cb...`, `plan.json` `561a4fc8...`) are archived separately from the historical readback. The package omits private prompts, paths and raw client logs.

The post-unseal scan (Sec. 11.3) used `d0e76598` (A, baseline), `70e2a47c` (B, short batches) and `b7c798b9` (C, four slots). The supplement records per-run counts in `comparison.json` and wire13 costs in `wire13/summary.json` (SHA-256 prefixes `b49f5be78c8a` and `2e26f9578a22`, respectively).

Fresh acquisition requires a compatible privileged Linux host. The x86 kit checks architecture and artifacts before running controls. No x86 results or pending human blinded reviews enter these tables.
