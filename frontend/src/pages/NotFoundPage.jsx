import { Link } from "react-router-dom";
import { ROUTES } from "../router.js";
import { SearchIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { EmptyState } from "../components/ui/States.jsx";

export default function NotFoundPage({ pathname }) {
  return (
    <>
      <PageHeader
        eyebrow="Navigation"
        title="Page not found"
        description="The requested route does not exist in TrustSOC."
      />
      <section className="surface-panel">
        <EmptyState
          icon={<SearchIcon size={18} />}
          title="No matching view"
          description={
            pathname
              ? `There is no page configured at "${pathname}".`
              : "Use the sidebar navigation to open a supported workspace view."
          }
          action={
            <Link className="button button-primary compact" to={ROUTES.OVERVIEW}>
              Return to Overview
            </Link>
          }
        />
      </section>
    </>
  );
}
