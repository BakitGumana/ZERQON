// The two navigation rows: a leaf destination and a disclosure that reveals
// its sub-items. Both are real buttons so tab order, Enter/Space and focus
// rings come from the platform.

import type { NavLeaf, NavParent, NavBadgeState } from "../../navigation/sidebar";
import { Icon } from "./icons";
import { NavCount, NavLiveDot } from "./nav-badge";

function Badge({ item, badges }: { item: NavLeaf | NavParent; badges: NavBadgeState }) {
  if (!item.badge) return null;
  if (item.badge === "findings") return <NavCount value={badges.findings} label="findings" />;
  if (item.badge === "queue") return <NavCount value={badges.queue} label="queued tasks" tone="warn" />;
  return badges.runningId ? <NavLiveDot /> : null;
}

export function NavLink({
  item,
  active,
  compact,
  nested,
  badges,
  onGo,
}: {
  item: NavLeaf;
  active: boolean;
  compact: boolean;
  nested?: boolean;
  badges: NavBadgeState;
  onGo: (screen: NavLeaf["screen"]) => void;
}) {
  return (
    <button
      type="button"
      className={`nav-link${nested ? " nav-sublink" : ""}${active ? " active" : ""}`}
      aria-current={active ? "page" : undefined}
      aria-label={compact ? item.label : undefined}
      title={compact ? item.label : undefined}
      onClick={() => onGo(item.screen)}
    >
      {nested ? (
        <span className="nav-guide" aria-hidden="true" />
      ) : (
        <span className="nav-ic" aria-hidden="true"><Icon name={item.icon} /></span>
      )}
      <span className="nav-label">{item.label}</span>
      <Badge item={item} badges={badges} />
    </button>
  );
}

export function NavDisclosure({
  item,
  screen,
  active,
  open,
  compact,
  badges,
  onToggle,
  onGo,
}: {
  item: NavParent;
  screen: NavLeaf["screen"];
  active: boolean;
  open: boolean;
  compact: boolean;
  badges: NavBadgeState;
  onToggle: () => void;
  onGo: (screen: NavLeaf["screen"]) => void;
}) {
  return (
    <>
      <button
        type="button"
        className={`nav-link nav-parent${active ? " active" : ""}${open ? " open" : ""}`}
        aria-expanded={compact ? undefined : open}
        aria-controls={`nav-children-${item.id}`}
        aria-label={compact ? `${item.label} - expand sidebar` : undefined}
        title={compact ? `${item.label} - expand sidebar` : undefined}
        onClick={onToggle}
      >
        <span className="nav-ic" aria-hidden="true"><Icon name={item.icon} /></span>
        <span className="nav-label">{item.label}</span>
        <Badge item={item} badges={badges} />
        <span className="nav-chevron" aria-hidden="true"><Icon name="chevron" size={14} /></span>
      </button>
      <div id={`nav-children-${item.id}`} className={`nav-children${open ? " open" : ""}`}>
        {item.children.map((child) => (
          <NavLink
            key={child.screen}
            item={child}
            active={child.screen === screen}
            compact={compact}
            nested
            badges={badges}
            onGo={onGo}
          />
        ))}
      </div>
    </>
  );
}
