import { useCallback, useEffect, useMemo, useState } from "react";
import { normalizeDecisionPhase3 } from "../../challenges.js";
import { persistDetailTab, resolveDetailTab } from "../../dashboardState.js";
import ChallengesTab from "./ChallengesTab.jsx";
import EvidenceTab from "./EvidenceTab.jsx";
import InvestigationHeader from "./InvestigationHeader.jsx";
import InvestigationTabs from "./InvestigationTabs.jsx";
import { resolveInvestigationTab } from "./investigationHelpers.js";
import ReportsTab from "./ReportsTab.jsx";
import ReviewTab from "./ReviewTab.jsx";
import TrustTab from "./TrustTab.jsx";

export default function DecisionDetails({
  decision,
  reliability,
  reliabilityError,
  actor,
  analysts,
  openReview,
  requestedTab = "",
  onTabChange,
  onFeedbackSaved,
  onInspect,
}) {
  const [activeTab, setActiveTab] = useState(() =>
    resolveInvestigationTab(requestedTab, openReview, resolveDetailTab("reports")),
  );
  const [focusedChallengeId, setFocusedChallengeId] = useState("");
  const phase3 = useMemo(() => normalizeDecisionPhase3(decision), [decision]);

  useEffect(() => {
    if (requestedTab) {
      const next = resolveInvestigationTab(requestedTab, false, activeTab);
      setActiveTab(next);
      persistDetailTab(next);
    } else if (openReview) {
      setActiveTab("review");
      persistDetailTab("review");
    }
  }, [decision.decision_id, requestedTab, openReview]);

  const selectTab = useCallback(
    (tabId) => {
      const safeTab = resolveInvestigationTab(tabId, false, "reports");
      setActiveTab(safeTab);
      persistDetailTab(safeTab);
      onTabChange?.(safeTab);
    },
    [onTabChange],
  );

  const handleNavigateToReview = useCallback(
    (challengeId = "") => {
      setFocusedChallengeId(challengeId || "");
      selectTab("review");
    },
    [selectTab],
  );

  const tabContent = useMemo(() => {
    if (activeTab === "reports") {
      return <ReportsTab key={decision.decision_id} decision={decision} onInspect={onInspect} />;
    }
    if (activeTab === "challenges") {
      return (
        <ChallengesTab
          key={decision.decision_id}
          decision={decision}
          onNavigateToReview={handleNavigateToReview}
          onInspect={onInspect}
        />
      );
    }
    if (activeTab === "trust") {
      return (
        <TrustTab
          decision={decision}
          reliability={reliability}
          reliabilityError={reliabilityError}
          onInspect={onInspect}
        />
      );
    }
    if (activeTab === "evidence") {
      return <EvidenceTab key={decision.decision_id} decision={decision} onInspect={onInspect} />;
    }
    return (
      <ReviewTab
        key={decision.decision_id}
        decision={decision}
        actor={actor}
        analysts={analysts}
        focusedChallengeId={focusedChallengeId}
        onFeedbackSaved={onFeedbackSaved}
      />
    );
  }, [
    activeTab,
    decision,
    reliability,
    reliabilityError,
    actor,
    analysts,
    focusedChallengeId,
    handleNavigateToReview,
    onFeedbackSaved,
    onInspect,
  ]);

  return (
    <div className="decision-workspace">
      <InvestigationHeader decision={decision} phase3={phase3} />

      <InvestigationTabs
        activeTab={activeTab}
        onSelectTab={selectTab}
        challengeCount={phase3.counts.total}
        blockingCount={phase3.counts.blocking}
        feedbackCount={decision.feedback_events?.length || 0}
      />

      <div
        id={`investigation-panel-${activeTab}`}
        role="tabpanel"
        aria-labelledby={`investigation-tab-${activeTab}`}
        className="tab-content"
      >
        {tabContent}
      </div>
    </div>
  );
}
