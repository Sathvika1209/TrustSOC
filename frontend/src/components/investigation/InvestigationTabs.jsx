import { useRef } from "react";
import { INVESTIGATION_TABS, getNextTabId } from "./investigationHelpers.js";

export default function InvestigationTabs({
  activeTab,
  onSelectTab,
  challengeCount = 0,
  blockingCount = 0,
  feedbackCount = 0,
}) {
  const tabRefs = useRef({});

  function handleKeyDown(event, tabId) {
    const nextId = getNextTabId(tabId, event.key);
    if (!nextId) return;
    event.preventDefault();
    onSelectTab(nextId);
    tabRefs.current[nextId]?.focus?.();
  }

  return (
    <div className="detail-tabs" role="tablist" aria-label="Investigation details">
      {INVESTIGATION_TABS.map(([id, label]) => {
        const isActive = activeTab === id;
        return (
          <button
            key={id}
            ref={(el) => {
              tabRefs.current[id] = el;
            }}
            id={`investigation-tab-${id}`}
            type="button"
            role="tab"
            aria-selected={isActive}
            aria-controls={`investigation-panel-${id}`}
            tabIndex={isActive ? 0 : -1}
            className={isActive ? "active" : ""}
            onClick={() => onSelectTab(id)}
            onKeyDown={(event) => handleKeyDown(event, id)}
          >
            <span>{label}</span>
            {id === "challenges" && challengeCount > 0 ? (
              <span
                className={`tab-count${blockingCount > 0 ? " tone-danger" : ""}`}
                aria-label={`${challengeCount} challenges${blockingCount > 0 ? `, ${blockingCount} blocking` : ""}`}
              >
                {challengeCount}
              </span>
            ) : null}
            {id === "review" && feedbackCount > 0 ? (
              <span
                className="tab-count"
                aria-label={`${feedbackCount} feedback records`}
              >
                {feedbackCount}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}
