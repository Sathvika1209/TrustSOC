export default function PaginationBar({
  loadedCount,
  totalCount,
  itemLabel = "items",
  loading = false,
  hasMore = loadedCount < totalCount,
  onLoadMore,
}) {
  if (!totalCount && !loadedCount) return null;
  return (
    <div className="ui-pagination-bar">
      <span className="ui-pagination-summary tabular">
        Showing <strong>{loadedCount}</strong> of <strong>{totalCount}</strong> {itemLabel}
      </span>
      {hasMore && onLoadMore && (
        <button
          type="button"
          className="button button-secondary compact"
          onClick={onLoadMore}
          disabled={loading}
        >
          {loading ? "Loading…" : "Load more"}
        </button>
      )}
    </div>
  );
}
