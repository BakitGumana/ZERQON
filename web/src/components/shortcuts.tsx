// ShortcutsModal: the "?" keyboard-shortcuts overlay (Session 5
// componentization - extracted verbatim from App.tsx).
export function ShortcutsModal(props: { onClose: () => void }) {
  return (
    <div className="modal-back" onClick={props.onClose}>
      <div className="modal panel" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head"><h3>Keyboard shortcuts</h3></div>
        <div className="modal-body kv">
          <div><b className="mono">Ctrl/⌘ K</b> - command palette</div>
          <div><b className="mono">g d/s/w/f/t/b/e/n/x/r/h/m/g</b> - dashboard/scan/workspaces/findings/target/brain/extracted/repeater/export/reasoning/history/modules/settings</div>
          <div><b className="mono">?</b> - this overlay</div>
          <div><b className="mono">Esc</b> - close overlays &amp; drawer</div>
          <div>In the evidence drawer: <b className="mono">Enter</b> confirm · <b className="mono">F</b> false-positive · <b className="mono">I</b> ignore · <b className="mono">C</b> copy probe</div>
        </div>
        <div className="modal-foot"><button className="btn-back" onClick={props.onClose}>Close</button></div>
      </div>
    </div>
  );
}
