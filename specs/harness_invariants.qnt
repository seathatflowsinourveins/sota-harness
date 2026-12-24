/// Governance rules of the harness as one state machine: the review gate and fix circuit breaker of
/// REVIEW.md, the worktree rule of ADR-0003, and the MASTER and freeze rules of ADR-0010.
///
/// It checks that the written rules hold together. It does not read GitHub, a worktree, or a host,
/// so it can't show that a real merge or cutover followed them. It models one pull request and one
/// cutover. It leaves out replacement pull requests, the model slug of a reviewer, and an owner who
/// withdraws the freeze-lift comment.
module harness_invariants {
  // The actions use these two limits, and the contract tests compare them with
  // ORCA_FLEET_MANIFEST.toml. The invariants and the tests below don't use them, so a changed limit
  // fails a test here too.
  pure val MAX_FIX_ROUNDS = 2
  pure val SAME_FAMILY_WAIVER_PERMITTED = false

  // ---------------------------------------------------------------------------------------------
  // State
  // ---------------------------------------------------------------------------------------------

  type Family = Anthropic | OpenAI | Google
  pure val FAMILIES = Set(Anthropic, OpenAI, Google)

  type PrStatus = Open | Merged | Closed
  type CiResult = Pending | Green | Red
  /// Tripped keeps the head on which the breaker triggered.
  type Breaker = Armed | Tripped(int)
  /// A number stands for a commit SHA. `head` is the commit that the reviewer read.
  type Review = { reviewer: Family, coldStart: bool, head: int, p0: int, p1: int }
  type PullRequest = {
    status: PrStatus,
    authors: Set[Family],
    head: int,
    ci: CiResult,
    reviews: Set[Review],
    fixRounds: int,
    breaker: Breaker,
  }

  /// `allCommitsSaved`: every commit is merged or pushed. A removed worktree keeps its last values.
  type Worktree = { exists: bool, clean: bool, allCommitsSaved: bool }

  /// A Stopped bot can still restart by itself. A Disabled one can't.
  type Bot = Running | Stopped | Disabled
  type Cutover = { freezeLifted: bool, oldMaster: Bot, newMaster: Bot, l11CutOver: bool }

  /// What ADR-0010 asks of a comment on noesis#622 before it counts as the freeze-lift comment.
  type CommentCondition = ExactFirstLine | DateCounts | OwnerWroteUnedited | AgentAccountInUse
  pure val FREEZE_LIFT_CONDITIONS =
    Set(ExactFirstLine, DateCounts, OwnerWroteUnedited, AgentAccountInUse)

  var pr: PullRequest
  var worktree: Worktree
  var cutover: Cutover

  action init = all {
    pr' = {
      status: Open,
      authors: Set(Anthropic),
      head: 1,
      ci: Pending,
      reviews: Set(),
      fixRounds: 0,
      breaker: Armed,
    },
    worktree' = { exists: true, clean: true, allCommitsSaved: true },
    cutover' = { freezeLifted: false, oldMaster: Running, newMaster: Disabled, l11CutOver: false },
  }

  // ---------------------------------------------------------------------------------------------
  // Pull request: opposite-family review and fix circuit breaker (REVIEW.md)
  // ---------------------------------------------------------------------------------------------

  /// A review counts only for the exact head, from a cold start, and from a family that wrote
  /// nothing in the pull request.
  pure def counts(p: PullRequest, r: Review): bool = and {
    r.head == p.head,
    r.coldStart,
    SAME_FAMILY_WAIVER_PERMITTED or not(p.authors.contains(r.reviewer)),
  }

  pure def passes(r: Review): bool = r.p0 == 0 and r.p1 == 0

  pure def headFailed(p: PullRequest): bool = or {
    p.ci == Red,
    p.reviews.exists(r => counts(p, r) and not(passes(r))),
  }

  pure def headApproved(p: PullRequest): bool = and {
    p.ci == Green,
    p.reviews.exists(r => counts(p, r) and passes(r)),
    not(headFailed(p)),
  }

  /// The breaker triggers when a head fails after the last permitted fix round.
  pure def withBreaker(p: PullRequest): PullRequest =
    if (p.breaker == Armed and headFailed(p) and p.fixRounds >= MAX_FIX_ROUNDS)
      { ...p, breaker: Tripped(p.head) }
    else p

  action finishCi(result: CiResult): bool = all {
    pr.status == Open,
    pr.ci == Pending,
    pr' = withBreaker({ ...pr, ci: result }),
    worktree' = worktree,
    cutover' = cutover,
  }

  action postReview(r: Review): bool = all {
    pr.status == Open,
    r.head <= pr.head,
    pr' = withBreaker({ ...pr, reviews: pr.reviews.union(Set(r)) }),
    worktree' = worktree,
    cutover' = cutover,
  }

  /// A review of the current head from a cold start.
  action review(reviewer: Family, p0: int, p1: int): bool =
    postReview({ reviewer: reviewer, coldStart: true, head: pr.head, p0: p0, p1: p1 })

  /// Commits everything in the worktree and pushes it. The push is a fix round if the head failed.
  action push(author: Family): bool = all {
    pr.status == Open,
    pr.breaker == Armed,
    worktree.exists,
    pr' = {
      ...pr,
      authors: pr.authors.union(Set(author)),
      head: pr.head + 1,
      ci: Pending,
      fixRounds: if (headFailed(pr)) pr.fixRounds + 1 else pr.fixRounds,
    },
    worktree' = { ...worktree, clean: true, allCommitsSaved: true },
    cutover' = cutover,
  }

  action merge = all {
    pr.status == Open,
    pr.breaker == Armed, // Follows from headApproved, but the rule names it.
    headApproved(pr),
    pr' = { ...pr, status: Merged },
    worktree' = worktree,
    cutover' = cutover,
  }

  action close = all {
    pr.status == Open,
    pr' = { ...pr, status: Closed },
    worktree' = worktree,
    cutover' = cutover,
  }

  // ---------------------------------------------------------------------------------------------
  // Worktree: destroy_on_merge_or_close (ADR-0003)
  // ---------------------------------------------------------------------------------------------

  action editFiles = all {
    worktree.exists,
    pr' = pr,
    worktree' = { ...worktree, clean: false },
    cutover' = cutover,
  }

  action commitWithoutPush = all {
    worktree.exists,
    not(worktree.clean),
    pr' = pr,
    worktree' = { ...worktree, clean: true, allCommitsSaved: false },
    cutover' = cutover,
  }

  /// Commits everything and pushes it to another branch, which leaves the pull request as it is.
  action saveToOtherBranch = all {
    worktree.exists,
    pr' = pr,
    worktree' = { ...worktree, clean: true, allCommitsSaved: true },
    cutover' = cutover,
  }

  action destroyWorktree = all {
    worktree.exists,
    pr.status != Open,
    worktree.clean,
    worktree.allCommitsSaved,
    pr' = pr,
    worktree' = { ...worktree, exists: false },
    cutover' = cutover,
  }

  // ---------------------------------------------------------------------------------------------
  // Cutover: one MASTER at a time, and nothing before the freeze-lift comment (ADR-0010)
  // ---------------------------------------------------------------------------------------------

  action setCutover(changed: Cutover): bool = all {
    pr' = pr,
    worktree' = worktree,
    cutover' = changed,
  }

  /// Any GitHub user can comment on noesis#622, so a comment may meet only some of the conditions.
  action commentOnFreeze(met: Set[CommentCondition]): bool =
    setCutover({
      ...cutover,
      freezeLifted: cutover.freezeLifted or met == FREEZE_LIFT_CONDITIONS,
    })

  action stopOldMaster = all {
    cutover.freezeLifted,
    cutover.oldMaster == Running,
    setCutover({ ...cutover, oldMaster: Stopped }),
  }

  action disableOldMaster = all {
    cutover.oldMaster == Stopped,
    setCutover({ ...cutover, oldMaster: Disabled }),
  }

  action oldMasterRestartsByItself = all {
    cutover.oldMaster == Stopped,
    setCutover({ ...cutover, oldMaster: Running }),
  }

  action startNewMaster = all {
    cutover.freezeLifted, // Follows from the next line, but the rule names it.
    cutover.oldMaster == Disabled,
    cutover.newMaster == Disabled,
    setCutover({ ...cutover, newMaster: Running }),
  }

  action stopNewMaster = all {
    cutover.newMaster == Running,
    setCutover({ ...cutover, newMaster: Stopped }),
  }

  action disableNewMaster = all {
    cutover.newMaster == Stopped,
    setCutover({ ...cutover, newMaster: Disabled }),
  }

  action newMasterRestartsByItself = all {
    cutover.newMaster == Stopped,
    setCutover({ ...cutover, newMaster: Running }),
  }

  action cutOverL11 = all {
    cutover.freezeLifted, // As in startNewMaster.
    cutover.oldMaster == Disabled,
    setCutover({ ...cutover, l11CutOver: true }),
  }

  /// The old MASTER starts again, which also takes back the L11 cutover.
  action rollBack = all {
    cutover.oldMaster == Disabled,
    cutover.newMaster == Disabled,
    setCutover({ ...cutover, oldMaster: Running, l11CutOver: false }),
  }

  // ---------------------------------------------------------------------------------------------
  // Every step that can happen
  // ---------------------------------------------------------------------------------------------

  action pullRequestStep = {
    nondet result = Set(Green, Red).oneOf()
    nondet author = FAMILIES.oneOf()
    nondet reviewer = FAMILIES.oneOf()
    nondet coldStart = Set(true, false).oneOf()
    nondet reviewedHead = 1.to(pr.head).oneOf()
    nondet p0 = 0.to(1).oneOf()
    nondet p1 = 0.to(1).oneOf()
    any {
      finishCi(result),
      postReview({ reviewer: reviewer, coldStart: coldStart, head: reviewedHead, p0: p0, p1: p1 }),
      push(author),
      merge,
      close,
    }
  }

  /// The usual course of a pull request. The step above already allows all of it, but random runs
  /// would then rarely reach a merge or the breaker.
  action usualPullRequestStep = {
    nondet result = Set(Green, Red).oneOf()
    nondet author = pr.authors.oneOf()
    nondet reviewer = FAMILIES.exclude(pr.authors).oneOf()
    nondet p1 = 0.to(1).oneOf()
    any {
      finishCi(result),
      review(reviewer, 0, p1),
      all { headFailed(pr), push(author) },
      merge,
    }
  }

  action worktreeStep = any {
    editFiles,
    commitWithoutPush,
    saveToOtherBranch,
    destroyWorktree,
  }

  action cutoverStep = {
    nondet met = FREEZE_LIFT_CONDITIONS.powerset().oneOf()
    any {
      commentOnFreeze(met),
      commentOnFreeze(FREEZE_LIFT_CONDITIONS),
      stopOldMaster,
      disableOldMaster,
      oldMasterRestartsByItself,
      startNewMaster,
      stopNewMaster,
      disableNewMaster,
      newMasterRestartsByItself,
      cutOverL11,
      rollBack,
    }
  }

  action step = any {
    pullRequestStep,
    usualPullRequestStep,
    worktreeStep,
    cutoverStep,
  }

  // ---------------------------------------------------------------------------------------------
  // Invariants. They restate the rules without the limits and helpers that the actions use.
  // ---------------------------------------------------------------------------------------------

  /// Cold-start reviews of exactly the current head by a family that wrote nothing in the PR.
  val validReviews = pr.reviews.filter(r => and {
    r.head == pr.head,
    r.coldStart,
    not(pr.authors.contains(r.reviewer)),
  })

  val mergeNeedsOppositeFamilyReview = pr.status == Merged implies and {
    pr.ci == Green,
    validReviews != Set(),
    validReviews.forall(r => r.p0 == 0 and r.p1 == 0),
  }

  val atMostTwoFixRounds = pr.fixRounds <= 2

  /// After the breaker triggers, nothing is pushed and nothing is merged.
  val breakerIsFinal = match pr.breaker {
    | Armed => true
    | Tripped(failedHead) => pr.head == failedHead and pr.status != Merged
  }

  /// A failed head after two fix rounds always triggers the breaker.
  val breakerIsNeverMissed = and {
    pr.fixRounds >= 2,
    pr.ci == Red or validReviews.exists(r => r.p0 > 0 or r.p1 > 0),
  } implies pr.breaker != Armed

  val destroyLosesNoWork = not(worktree.exists) implies and {
    pr.status != Open,
    worktree.clean,
    worktree.allCommitsSaved,
  }

  val activeMasters =
    (if (cutover.oldMaster == Running) 1 else 0) + (if (cutover.newMaster == Running) 1 else 0)

  val atMostOneMaster = activeMasters <= 1

  val nothingChangesDuringFreeze = not(cutover.freezeLifted) implies and {
    cutover.oldMaster == Running,
    cutover.newMaster == Disabled,
    not(cutover.l11CutOver),
  }

  /// A new MASTER that is only stopped can restart, so the old one must stay disabled for it too.
  val cutoverNeedsOldMasterDisabled =
    (cutover.l11CutOver or cutover.newMaster != Disabled) implies cutover.oldMaster == Disabled

  val allInvariants = and {
    mergeNeedsOppositeFamilyReview,
    atMostTwoFixRounds,
    breakerIsFinal,
    breakerIsNeverMissed,
    destroyLosesNoWork,
    atMostOneMaster,
    nothingChangesDuringFreeze,
    cutoverNeedsOldMasterDisabled,
  }

  // ---------------------------------------------------------------------------------------------
  // States that random runs must reach, because an invariant proves nothing about a state that no
  // run reaches. `quint run` prints how many runs reached each one. It only warns about a missed
  // one, so the tests below reach all of them too.
  // ---------------------------------------------------------------------------------------------

  observation pullRequestMerged = pr.status == Merged
  observation secondFixRound = pr.fixRounds == 2
  observation breakerTripped = pr.breaker != Armed
  observation worktreeDestroyed = not(worktree.exists)
  observation newMasterRuns = cutover.newMaster == Running
  observation cutoverDone = cutover.l11CutOver

  // ---------------------------------------------------------------------------------------------
  // Tests. `x.fail()` passes only if x is impossible, and `any { x, y }.fail()` only if both are.
  // ---------------------------------------------------------------------------------------------

  run oppositeFamilyReviewMergesTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 0)).then(merge)
      .expect(pr.status == Merged and allInvariants)

  run mergeWithoutReviewIsRejectedTest = init.then(finishCi(Green)).then(merge.fail())

  run mergeBeforeCiIsRejectedTest = init.then(review(OpenAI, 0, 0)).then(merge.fail())

  run mergeWithRedCiIsRejectedTest =
    init.then(finishCi(Red)).then(review(OpenAI, 0, 0)).then(merge.fail())

  run sameFamilyReviewIsRejectedTest =
    init.then(finishCi(Green)).then(review(Anthropic, 0, 0)).then(merge.fail())

  run reviewByLaterAuthorIsRejectedTest =
    init.then(push(Google)).then(finishCi(Green)).then(review(Google, 0, 0)).then(merge.fail())

  run warmStartReviewIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ reviewer: OpenAI, coldStart: false, head: pr.head, p0: 0, p1: 0 }))
      .then(merge.fail())

  run p0BlocksMergeTest =
    init.then(finishCi(Green)).then(review(OpenAI, 1, 0)).then(merge.fail())

  run p1BlocksMergeTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 1)).then(merge.fail())

  run secondOpinionDoesNotClearBlockerTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 1)).then(review(Google, 0, 0))
      .then(merge.fail())

  run reviewOfOlderHeadIsRejectedTest =
    init.then(review(OpenAI, 0, 0)).then(push(Anthropic)).then(finishCi(Green)).then(merge.fail())

  run pushWithoutFailureIsNoFixRoundTest =
    init.then(push(Anthropic)).expect(pr.head == 2 and pr.fixRounds == 0)

  /// Two failed heads, each answered by a push. The first fails its review and the second its CI.
  run twoFixRounds =
    init.then(review(OpenAI, 0, 1)).then(push(Anthropic)).then(finishCi(Red)).then(push(Anthropic))

  run mergeAfterTwoFixRoundsTest =
    twoFixRounds.expect(pr.fixRounds == 2 and pr.breaker == Armed)
      .then(finishCi(Green)).then(review(OpenAI, 0, 0)).then(merge)
      .expect(pr.status == Merged and allInvariants)

  run failedReviewTripsBreakerTest =
    twoFixRounds.then(finishCi(Green)).then(review(OpenAI, 1, 0))
      .expect(pr.breaker == Tripped(3) and allInvariants)
      .then(any { push(Anthropic), merge }.fail())

  run failedCiTripsBreakerTest =
    twoFixRounds.then(finishCi(Red)).then(review(OpenAI, 0, 0))
      .expect(pr.breaker == Tripped(3) and allInvariants)
      .then(any { push(Anthropic), merge }.fail())

  run trippedPullRequestCanBeClosedTest =
    twoFixRounds.then(finishCi(Red)).then(close).expect(pr.status == Closed and allInvariants)

  run closedPullRequestIsFinalTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 0)).then(close)
      .then(any { push(Anthropic), merge, review(OpenAI, 0, 0) }.fail())

  run destroyAfterMergeTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 0)).then(merge).then(destroyWorktree)
      .expect(not(worktree.exists) and allInvariants)

  run destroyAfterCloseTest =
    init.then(close).then(destroyWorktree).expect(not(worktree.exists) and allInvariants)

  run destroyWhileOpenIsRejectedTest = init.then(destroyWorktree.fail())

  run destroyWithUncommittedWorkIsRejectedTest =
    init.then(close).then(editFiles).then(destroyWorktree.fail())

  run destroyWithUnpushedCommitsIsRejectedTest =
    init.then(close).then(editFiles).then(commitWithoutPush)
      .expect(worktree.clean).then(destroyWorktree.fail())

  run destroyAfterSavingWorkTest =
    init.then(close).then(editFiles).then(commitWithoutPush).then(saveToOtherBranch)
      .then(destroyWorktree).expect(not(worktree.exists) and allInvariants)

  run liftFreeze = init.then(commentOnFreeze(FREEZE_LIFT_CONDITIONS))

  run cutoverTest =
    liftFreeze.then(stopOldMaster).then(disableOldMaster).then(startNewMaster).then(cutOverL11)
      .expect(cutover.newMaster == Running and cutover.l11CutOver and allInvariants)

  run nothingStartsDuringFreezeTest =
    init.then(any { stopOldMaster, startNewMaster, cutOverL11 }.fail())

  // One test for each condition that a comment can miss.
  run commentWithOtherWordingLiftsNothingTest =
    init.then(commentOnFreeze(FREEZE_LIFT_CONDITIONS.exclude(Set(ExactFirstLine))))
      .then(any { stopOldMaster, startNewMaster, cutOverL11 }.fail())

  run commentBeforeTheDateLiftsNothingTest =
    init.then(commentOnFreeze(FREEZE_LIFT_CONDITIONS.exclude(Set(DateCounts))))
      .then(any { stopOldMaster, startNewMaster, cutOverL11 }.fail())

  run commentByAnotherAuthorLiftsNothingTest =
    init.then(commentOnFreeze(FREEZE_LIFT_CONDITIONS.exclude(Set(OwnerWroteUnedited))))
      .then(any { stopOldMaster, startNewMaster, cutOverL11 }.fail())

  run commentBeforeTheAgentAccountLiftsNothingTest =
    init.then(commentOnFreeze(FREEZE_LIFT_CONDITIONS.exclude(Set(AgentAccountInUse))))
      .then(any { stopOldMaster, startNewMaster, cutOverL11 }.fail())

  run cutoverWhileOldMasterRunsIsRejectedTest =
    liftFreeze.then(any { startNewMaster, cutOverL11 }.fail())

  run cutoverWhileOldMasterCanRestartIsRejectedTest =
    liftFreeze.then(stopOldMaster).then(any { startNewMaster, cutOverL11 }.fail())

  run secondNewMasterIsRejectedTest =
    liftFreeze.then(stopOldMaster).then(disableOldMaster).then(startNewMaster)
      .then(startNewMaster.fail())

  run rollBackTest =
    liftFreeze.then(stopOldMaster).then(disableOldMaster).then(startNewMaster).then(cutOverL11)
      .then(stopNewMaster).then(disableNewMaster).then(rollBack)
      .expect(cutover.oldMaster == Running and not(cutover.l11CutOver) and allInvariants)

  run rollBackWhileNewMasterRunsIsRejectedTest =
    liftFreeze.then(stopOldMaster).then(disableOldMaster).then(startNewMaster).then(rollBack.fail())

  run rollBackWhileNewMasterCanRestartIsRejectedTest =
    liftFreeze.then(stopOldMaster).then(disableOldMaster).then(startNewMaster).then(stopNewMaster)
      .then(rollBack.fail())
}
