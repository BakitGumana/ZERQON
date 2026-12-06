// Workspace switcher. Expanded it is a labelled select; collapsed it is a
// single folder button that expands the rail, because a native select cannot
// fit a 64px rail without clipping its own options.

import type { Workspace } from "../../api";
import { Select } from "../select";
import { Icon } from "./icons";

export function WorkspaceSwitcher({
  workspaces,
  activeWorkspace,
  onWorkspace,
  compact,
  onExpand,
}: {
  workspaces?: Workspace[];
  activeWorkspace?: string;
  onWorkspace?: (id: string) => void;
  compact: boolean;
  onExpand: () => void;
}) {
  if (!workspaces || workspaces.length === 0 || !onWorkspace) return null;

  const active = workspaces.find((w) => w.id === activeWorkspace) ?? workspaces[0];

  if (compact) {
    return (
      <button
        type="button"
        className="nav-workspace-button"
        onClick={onExpand}
        title={`Workspace: ${active?.name ?? "default"} — expand sidebar`}
        aria-label={`Workspace: ${active?.name ?? "default"}. Expand sidebar.`}
      >
        <Icon name="workspaces" />
      </button>
    );
  }

  return (
    <div className="nav-workspace">
      <span className="nav-workspace-label">Workspace</span>
      <Select
        aria-label="active workspace"
        value={activeWorkspace ?? workspaces[0]?.id ?? ""}
        onChange={onWorkspace}
        style={{ width: "100%", minWidth: 0 }}
        options={workspaces.map((w) => ({ value: w.id, label: w.name }))}
      />
    </div>
  );
}
