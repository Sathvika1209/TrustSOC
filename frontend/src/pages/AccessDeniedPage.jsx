import { Link } from "react-router-dom";
import { ROUTES } from "../router.js";
import { LockIcon } from "../components/ui/Icons.jsx";
import PageHeader from "../components/ui/PageHeader.jsx";
import { EmptyState } from "../components/ui/States.jsx";

export default function AccessDeniedPage({
  title = "Access denied",
  description = "Your current analyst role does not have permission to open this workspace.",
}) {
  return (
    <>
      <PageHeader
        eyebrow="Authorization"
        title={title}
        description="Access is enforced by organization and role policy."
      />
      <section className="surface-panel">
        <EmptyState
          icon={<LockIcon size={18} />}
          title="Insufficient privileges"
          description={description}
          action={
            <Link className="button button-primary compact" to={ROUTES.OVERVIEW}>
              Back to Overview
            </Link>
          }
        />
      </section>
    </>
  );
}
