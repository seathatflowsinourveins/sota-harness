/// Governance rules of the harness as one state machine: the review gate and fix circuit breaker of
/// REVIEW.md, the worktree rule of ADR-0003, and the MASTER and freeze rules of ADR-0010.
///
/// It checks that the written rules hold together. It does not read GitHub, a worktree, or a host,
/// so it can't show that a real merge or cutover followed them. A `bool` such as `cleanCheckout` or
/// `oldDelegatesStopped` stands for something that a person or an agent has to check, and the model
/// takes it as given. The invariants say what must never happen, not that a required step, such as
/// removing a clean worktree, is ever taken.
///
/// It models one pull request with its worktree, and one move of the MASTER. It leaves out:
/// - Pull request: one that replaces a closed one and inherits its findings and fix rounds, commits
///   that reach `main` after a review, a second CI run of the same commit, the merge mode, and what
///   the owner decides after the breaker has triggered.
/// - Worktree: a remote branch that is deleted after it saved the work, and the owner's review of a
///   worktree that was kept.
/// - Cutover: an owner who takes back the freeze-lift comment after the old MASTER has stopped,
///   what happens to the open items, the cap of 13 bots, the setup of the new host, the MySQL
///   Retirement Gate, and the checklist for the time after the freeze.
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
  /// One result for all required jobs: Green if every one passed, Red if any failed.
  type CiResult = Pending | Green | Red
  /// Tripped keeps the head on which the breaker triggered.
  type Breaker = Armed | Tripped(int)
  /// A number stands for a commit SHA. `head` is the commit that the reviewer read. The rest are
  /// facts about the review itself. The author's worktree doesn't show them: the reviewer can use
  /// another checkout, and the worktree can change between the review and the merge.
  /// - `approvedModel`: the model may review. `gemini-helium` may not.
  /// - `cleanCheckout`: the reviewer read exactly `head`, without uncommitted changes.
  /// - `readOnly`: the review changed nothing.
  /// - `freshBase`: the base was a freshly fetched `refs/remotes/origin/main`, not a local `main`,
  ///   which can be behind.
  /// - `verdictLine`: the posted verdict starts with the line of REVIEW.md.
  type Review = {
    reviewer: Family,
    approvedModel: bool,
    coldStart: bool,
    cleanCheckout: bool,
    readOnly: bool,
    freshBase: bool,
    verdictLine: bool,
    head: int,
    p0: int,
    p1: int,
  }
  type PullRequest = {
    status: PrStatus,
    authors: Set[Family],
    head: int,
    ci: CiResult,
    reviews: Set[Review],
    fixRounds: int,
    breaker: Breaker,
  }

  /// `clean`: no uncommitted work. Ignored results count as work, but caches, virtual environments,
  /// and build output don't. `allCommitsSaved`: each commit is in the merged pull request's final
  /// head, or in a branch or pull request head on the remote. A removed worktree keeps its last
  /// values.
  type Worktree = { exists: bool, clean: bool, allCommitsSaved: bool }

  /// A Stopped bot can still restart by itself. A Disabled one can't, not even after a reboot.
  type Bot = Running | Stopped | Disabled

  /// A comment on noesis#622, with everything that ADR-0010 asks about it. Any GitHub user can post
  /// one. `isMinimized` is GitHub's name for a hidden comment.
  type Comment = {
    exactFirstLine: bool,
    dateCounts: bool,
    ownerWroteIt: bool,
    edited: bool,
    isMinimized: bool,
    withdrawn: bool,
    agentAccountInUse: bool,
  }
  /// `openItemsAssigned`: the owner has decided who finishes the open items of the old bots.
  /// `oldDelegatesStopped`: it is confirmed that no other bot still acts for the old MASTER.
  /// `l11CutOver`: ADR-0010 names only the freeze-lift comment as its condition. The model is
  /// stricter and also asks for everything that has to be true of the old MASTER.
  type Cutover = {
    comments: Set[Comment],
    openItemsAssigned: bool,
    oldMaster: Bot,
    oldDelegatesStopped: bool,
    newMaster: Bot,
    l11CutOver: bool,
  }

  /// The only comment that lifts the freeze.
  pure val FREEZE_LIFT_COMMENT: Comment = {
    exactFirstLine: true,
    dateCounts: true,
    ownerWroteIt: true,
    edited: false,
    isMinimized: false,
    withdrawn: false,
    agentAccountInUse: true,
  }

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
    cutover' = {
      comments: Set(),
      openItemsAssigned: false,
      oldMaster: Running,
      oldDelegatesStopped: false,
      newMaster: Disabled,
      l11CutOver: false,
    },
  }

  // ---------------------------------------------------------------------------------------------
  // Pull request: opposite-family review and fix circuit breaker (REVIEW.md)
  // ---------------------------------------------------------------------------------------------

  /// A review counts only if it read the exact head from a clean checkout, changed nothing, used a
  /// fresh base and a cold start, has its verdict line, and is by an approved model of a family
  /// that wrote nothing in the pull request.
  pure def counts(p: PullRequest, r: Review): bool = and {
    r.head == p.head,
    r.cleanCheckout,
    r.readOnly,
    r.freshBase,
    r.coldStart,
    r.verdictLine,
    r.approvedModel,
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

  /// A review that follows REVIEW.md, except that its reviewer may be of an author's family.
  def properReview(reviewer: Family, p0: int, p1: int): Review = {
    reviewer: reviewer,
    approvedModel: true,
    coldStart: true,
    cleanCheckout: true,
    readOnly: true,
    freshBase: true,
    verdictLine: true,
    head: pr.head,
    p0: p0,
    p1: p1,
  }

  action review(reviewer: Family, p0: int, p1: int): bool =
    postReview(properReview(reviewer, p0, p1))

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
  // Cutover: one MASTER at a time, and nothing before the freeze-lift comment (ADR-0010). The new
  // MASTER starts only after the owner has assigned the open items, the old MASTER can't restart,
  // and no other bot still acts for it.
  // ---------------------------------------------------------------------------------------------

  action setCutover(changed: Cutover): bool = all {
    pr' = pr,
    worktree' = worktree,
    cutover' = changed,
  }

  /// One comment has to meet every condition. Several that each meet some of them lift nothing.
  pure def freezeLifted(c: Cutover): bool = c.comments.exists(comment => and {
    comment.exactFirstLine,
    comment.dateCounts,
    comment.ownerWroteIt,
    not(comment.edited),
    not(comment.isMinimized),
    not(comment.withdrawn),
    comment.agentAccountInUse,
  })

  action commentOnFreeze(comment: Comment): bool =
    setCutover({ ...cutover, comments: cutover.comments.union(Set(comment)) })

  /// The owner hides every comment, or withdraws it in a later one. ADR-0010 doesn't say what
  /// follows once the old MASTER has stopped, so the model allows this only while it runs.
  action takeBackComments(hide: bool): bool = all {
    cutover.oldMaster == Running,
    cutover.newMaster == Disabled,
    not(cutover.l11CutOver),
    setCutover({
      ...cutover,
      comments: cutover.comments.map(comment =>
        if (hide) { ...comment, isMinimized: true } else { ...comment, withdrawn: true }
      ),
    }),
  }

  action assignOpenItems = all {
    freezeLifted(cutover),
    not(cutover.openItemsAssigned),
    setCutover({ ...cutover, openItemsAssigned: true }),
  }

  action stopOldMaster = all {
    freezeLifted(cutover),
    cutover.openItemsAssigned,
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

  /// Disabling the old MASTER doesn't stop the bots that act for it, so this is a step of its own.
  /// It comes after, because an old MASTER that can restart can also use them again.
  action confirmOldDelegatesStopped = all {
    cutover.oldMaster == Disabled,
    not(cutover.oldDelegatesStopped),
    setCutover({ ...cutover, oldDelegatesStopped: true }),
  }

  action startNewMaster = all {
    // The first two follow from the third, but the rule names them.
    freezeLifted(cutover),
    cutover.oldMaster == Disabled,
    cutover.oldDelegatesStopped,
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
    // As in startNewMaster.
    freezeLifted(cutover),
    cutover.oldMaster == Disabled,
    cutover.oldDelegatesStopped,
    setCutover({ ...cutover, l11CutOver: true }),
  }

  /// The old MASTER starts again, which also takes back the L11 cutover. ADR-0010 doesn't describe
  /// another cutover after that. The model takes it from the first step, because other bots can act
  /// for the old MASTER again and there can be new open items.
  action rollBack = all {
    cutover.oldMaster == Disabled,
    cutover.newMaster == Disabled,
    setCutover({
      ...cutover,
      openItemsAssigned: false,
      oldMaster: Running,
      oldDelegatesStopped: false,
      l11CutOver: false,
    }),
  }

  // ---------------------------------------------------------------------------------------------
  // Every step that can happen
  // ---------------------------------------------------------------------------------------------

  /// Any review of any head so far. Quint tries every combination of these choices when the review
  /// can't be posted. That is slow, so the status comes first.
  action anyReview = all {
    pr.status == Open,
    {
      nondet reviewer = FAMILIES.oneOf()
      nondet approvedModel = Set(true, false).oneOf()
      nondet coldStart = Set(true, false).oneOf()
      nondet cleanCheckout = Set(true, false).oneOf()
      nondet readOnly = Set(true, false).oneOf()
      nondet freshBase = Set(true, false).oneOf()
      nondet verdictLine = Set(true, false).oneOf()
      nondet reviewedHead = 1.to(pr.head).oneOf()
      nondet p0 = 0.to(1).oneOf()
      nondet p1 = 0.to(1).oneOf()
      postReview({
        reviewer: reviewer,
        approvedModel: approvedModel,
        coldStart: coldStart,
        cleanCheckout: cleanCheckout,
        readOnly: readOnly,
        freshBase: freshBase,
        verdictLine: verdictLine,
        head: reviewedHead,
        p0: p0,
        p1: p1,
      })
    },
  }

  action pullRequestStep = {
    nondet result = Set(Green, Red).oneOf()
    nondet author = FAMILIES.oneOf()
    any {
      finishCi(result),
      anyReview,
      push(author),
      merge,
      close,
    }
  }

  /// The usual course of a pull request, and reviews of the current head that miss one condition.
  /// The step above already allows all of it, but random runs would then rarely reach a merge or
  /// the breaker, or try to merge with only such a review.
  action usualPullRequestStep = {
    nondet result = Set(Green, Red).oneOf()
    nondet author = pr.authors.oneOf()
    nondet reviewer = FAMILIES.exclude(pr.authors).oneOf()
    nondet p1 = 0.to(1).oneOf()
    val proper = properReview(reviewer, 0, p1)
    nondet nearMiss = Set(
      { ...proper, reviewer: author },
      { ...proper, approvedModel: false },
      { ...proper, coldStart: false },
      { ...proper, cleanCheckout: false },
      { ...proper, readOnly: false },
      { ...proper, freshBase: false },
      { ...proper, verdictLine: false },
    ).oneOf()
    any {
      finishCi(result),
      postReview(proper),
      postReview(nearMiss),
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

  /// Comments that miss exactly one condition.
  pure val NEAR_MISS_COMMENTS = Set(
    { ...FREEZE_LIFT_COMMENT, exactFirstLine: false },
    { ...FREEZE_LIFT_COMMENT, dateCounts: false },
    { ...FREEZE_LIFT_COMMENT, ownerWroteIt: false },
    { ...FREEZE_LIFT_COMMENT, edited: true },
    { ...FREEZE_LIFT_COMMENT, isMinimized: true },
    { ...FREEZE_LIFT_COMMENT, withdrawn: true },
    { ...FREEZE_LIFT_COMMENT, agentAccountInUse: false },
  )

  action commentStep = {
    nondet nearMiss = NEAR_MISS_COMMENTS.oneOf()
    nondet hide = Set(true, false).oneOf()
    any {
      commentOnFreeze(nearMiss),
      commentOnFreeze(FREEZE_LIFT_COMMENT),
      takeBackComments(hide),
    }
  }

  /// Apart from the comments, so that random runs get far enough to start the new MASTER.
  action cutoverStep = any {
    assignOpenItems,
    stopOldMaster,
    disableOldMaster,
    oldMasterRestartsByItself,
    confirmOldDelegatesStopped,
    startNewMaster,
    stopNewMaster,
    disableNewMaster,
    newMasterRestartsByItself,
    cutOverL11,
    rollBack,
  }

  action step = any {
    pullRequestStep,
    usualPullRequestStep,
    worktreeStep,
    commentStep,
    cutoverStep,
  }

  // ---------------------------------------------------------------------------------------------
  // Invariants. They restate the rules without the limits and conditions that the actions use.
  // ---------------------------------------------------------------------------------------------

  /// Cold-start, read-only reviews of a clean checkout of exactly the current head, against a fresh
  /// base, with a verdict line, by an approved model of a family that wrote nothing in the PR.
  val validReviews = pr.reviews.filter(r => and {
    r.head == pr.head,
    r.cleanCheckout,
    r.readOnly,
    r.freshBase,
    r.coldStart,
    r.verdictLine,
    r.approvedModel,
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

  val nothingChangesDuringFreeze = not(cutover.comments.contains(FREEZE_LIFT_COMMENT)) implies and {
    cutover.oldMaster == Running,
    not(cutover.oldDelegatesStopped),
    cutover.newMaster == Disabled,
    not(cutover.l11CutOver),
  }

  /// The steps of ADR-0010 in their order. A new MASTER that is only stopped can restart, so for it
  /// too the old one must stay disabled and the bots that acted for the old one stopped.
  val cutoverKeepsItsOrder = and {
    cutover.oldMaster != Running implies cutover.openItemsAssigned,
    cutover.oldDelegatesStopped implies cutover.oldMaster == Disabled,
    (cutover.l11CutOver or cutover.newMaster != Disabled) implies and {
      cutover.oldMaster == Disabled,
      cutover.oldDelegatesStopped,
    },
  }

  val allInvariants = and {
    mergeNeedsOppositeFamilyReview,
    atMostTwoFixRounds,
    breakerIsFinal,
    breakerIsNeverMissed,
    destroyLosesNoWork,
    atMostOneMaster,
    nothingChangesDuringFreeze,
    cutoverKeepsItsOrder,
  }

  // ---------------------------------------------------------------------------------------------
  // States that random runs must reach, because an invariant proves nothing about a state that no
  // run reaches. `quint run` only warns about a missed one, so the gate also looks for each of them
  // with `quint run --observation`, which fails if no run reaches it. Several `--observation` flags
  // in one command need only one of them reached, so each one has its own command.
  // ---------------------------------------------------------------------------------------------

  observation pullRequestMerged = pr.status == Merged
  observation secondFixRound = pr.fixRounds == 2
  observation breakerTripped = pr.breaker != Armed
  observation unsavedWorkLeft =
    pr.status != Open and not(worktree.clean) and not(worktree.allCommitsSaved)
  observation worktreeDestroyed = not(worktree.exists)
  observation newMasterRuns = cutover.newMaster == Running
  observation newMasterCanRestart = cutover.newMaster == Stopped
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

  /// This is what REVIEW.md says about `gemini-helium`.
  run reviewByModelWithoutApprovalIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(Google, 0, 0), approvedModel: false })).then(merge.fail())

  run warmStartReviewIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(OpenAI, 0, 0), coldStart: false })).then(merge.fail())

  /// The author's worktree is clean here. Only the reviewer's checkout isn't.
  run dirtyCheckoutReviewIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(OpenAI, 0, 0), cleanCheckout: false }))
      .expect(worktree.clean).then(merge.fail())

  run reviewThatChangedSomethingIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(OpenAI, 0, 0), readOnly: false })).then(merge.fail())

  /// Later edits by the author don't change what the reviewer read, and the merge leaves them out.
  run editsAfterTheReviewDoNotBlockMergeTest =
    init.then(finishCi(Green)).then(review(OpenAI, 0, 0)).then(editFiles).then(merge)
      .expect(pr.status == Merged and not(worktree.clean) and allInvariants)

  run staleBaseReviewIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(OpenAI, 0, 0), freshBase: false })).then(merge.fail())

  run reviewWithoutVerdictLineIsRejectedTest =
    init.then(finishCi(Green))
      .then(postReview({ ...properReview(OpenAI, 0, 0), verdictLine: false })).then(merge.fail())

  /// Merges with this one review, whatever it says. No step does this.
  action mergeUnchecked(r: Review): bool = all {
    pr' = { ...pr, status: Merged, ci: Green, reviews: Set(r) },
    worktree' = worktree,
    cutover' = cutover,
  }

  /// The invariants notice each condition by itself, and accept the review that meets them all.
  run invariantRefusesMergeWithoutProperReviewTest =
    init.then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), head: 0 }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), cleanCheckout: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), readOnly: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), freshBase: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), coldStart: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), verdictLine: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked({ ...properReview(OpenAI, 0, 0), approvedModel: false }))
      .expect(not(allInvariants))
      .then(mergeUnchecked(properReview(Anthropic, 0, 0)))
      .expect(not(allInvariants))
      .then(mergeUnchecked(properReview(OpenAI, 1, 0)))
      .expect(not(allInvariants))
      .then(mergeUnchecked(properReview(OpenAI, 0, 1)))
      .expect(not(allInvariants))
      .then(mergeUnchecked(properReview(OpenAI, 0, 0)))
      .expect(allInvariants)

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

  /// The steps of the cutover. None may be possible without the freeze-lift comment.
  action anyCutoverStep = any {
    assignOpenItems,
    stopOldMaster,
    disableOldMaster,
    confirmOldDelegatesStopped,
    startNewMaster,
    cutOverL11,
  }

  run liftFreeze = init.then(commentOnFreeze(FREEZE_LIFT_COMMENT))

  run disableOldMasterAfterFreeze =
    liftFreeze.then(assignOpenItems).then(stopOldMaster).then(disableOldMaster)

  run prepareNewMaster = disableOldMasterAfterFreeze.then(confirmOldDelegatesStopped)

  run cutoverTest =
    prepareNewMaster.then(startNewMaster).then(cutOverL11)
      .expect(cutover.newMaster == Running and cutover.l11CutOver and allInvariants)

  run nothingStartsDuringFreezeTest = init.then(anyCutoverStep.fail())

  // One test for each condition that a comment can miss.
  run commentWithOtherWordingLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, exactFirstLine: false }))
      .then(anyCutoverStep.fail())

  run commentBeforeTheDateLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, dateCounts: false }))
      .then(anyCutoverStep.fail())

  run commentByAnotherAuthorLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, ownerWroteIt: false }))
      .then(anyCutoverStep.fail())

  run editedCommentLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, edited: true }))
      .then(anyCutoverStep.fail())

  run hiddenCommentLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, isMinimized: true }))
      .then(anyCutoverStep.fail())

  /// No action stops the old MASTER like this. It shows that the invariants would notice.
  run invariantRefusesHiddenCommentTest =
    init.then(setCutover({
      ...cutover,
      comments: Set({ ...FREEZE_LIFT_COMMENT, isMinimized: true }),
      openItemsAssigned: true,
      oldMaster: Stopped,
    })).expect(not(allInvariants))

  run withdrawnCommentLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, withdrawn: true }))
      .then(anyCutoverStep.fail())

  run commentBeforeTheAgentAccountLiftsNothingTest =
    init.then(commentOnFreeze({ ...FREEZE_LIFT_COMMENT, agentAccountInUse: false }))
      .then(anyCutoverStep.fail())

  // The items are assigned here, so only the freeze still keeps the old MASTER from being stopped.
  run hidingTheCommentLaterRestoresTheFreezeTest =
    liftFreeze.then(assignOpenItems).then(takeBackComments(true)).then(anyCutoverStep.fail())

  run withdrawingTheCommentLaterRestoresTheFreezeTest =
    liftFreeze.then(assignOpenItems).then(takeBackComments(false)).then(anyCutoverStep.fail())

  run stopBeforeOpenItemsAreAssignedIsRejectedTest = liftFreeze.then(stopOldMaster.fail())

  run cutoverWhileOldMasterRunsIsRejectedTest =
    liftFreeze.then(assignOpenItems)
      .then(any { confirmOldDelegatesStopped, startNewMaster, cutOverL11 }.fail())

  run cutoverWhileOldMasterCanRestartIsRejectedTest =
    liftFreeze.then(assignOpenItems).then(stopOldMaster)
      .then(any { confirmOldDelegatesStopped, startNewMaster, cutOverL11 }.fail())

  /// The old MASTER can't restart here, but another bot may still act for it.
  run cutoverWithoutDelegateConfirmationIsRejectedTest =
    disableOldMasterAfterFreeze.expect(cutover.oldMaster == Disabled and allInvariants)
      .then(any { startNewMaster, cutOverL11 }.fail())

  // No action skips a step like these four. They show that the invariants would notice.
  run invariantRefusesStopBeforeOpenItemsAreAssignedTest =
    liftFreeze.then(setCutover({ ...cutover, oldMaster: Stopped }))
      .expect(not(allInvariants))

  run invariantRefusesNewMasterWithoutDelegateConfirmationTest =
    disableOldMasterAfterFreeze.then(setCutover({ ...cutover, newMaster: Running }))
      .expect(not(allInvariants))

  run invariantRefusesL11CutoverWithoutDelegateConfirmationTest =
    disableOldMasterAfterFreeze.then(setCutover({ ...cutover, l11CutOver: true }))
      .expect(not(allInvariants))

  run invariantRefusesOldDelegateConfirmationAfterRestartTest =
    prepareNewMaster.then(setCutover({ ...cutover, oldMaster: Running }))
      .expect(not(allInvariants))

  run secondNewMasterIsRejectedTest =
    prepareNewMaster.then(startNewMaster).then(startNewMaster.fail())

  run rollBackTest =
    prepareNewMaster.then(startNewMaster).then(cutOverL11)
      .then(stopNewMaster).then(disableNewMaster).then(rollBack)
      .expect(cutover.oldMaster == Running and not(cutover.l11CutOver) and allInvariants)

  run stopAfterRollBackNeedsNewAssignmentTest =
    prepareNewMaster.then(rollBack).then(stopOldMaster.fail())

  run cutoverAfterRollBackNeedsNewDelegateConfirmationTest =
    prepareNewMaster.then(rollBack)
      .then(assignOpenItems).then(stopOldMaster).then(disableOldMaster)
      .then(any { startNewMaster, cutOverL11 }.fail())

  run rollBackWhileNewMasterRunsIsRejectedTest =
    prepareNewMaster.then(startNewMaster).then(rollBack.fail())

  run rollBackWhileNewMasterCanRestartIsRejectedTest =
    prepareNewMaster.then(startNewMaster).then(stopNewMaster).then(rollBack.fail())
}
