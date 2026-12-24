import { StrictMode, Component, type ReactNode } from 'react'
import { createRoot } from 'react-dom/client'
import './styles.css'
import App from './App.tsx'

// ErrorBoundary keeps a render crash from blanking the whole console:
// without it React unmounts the root and the page goes black.
class ErrorBoundary extends Component<{ children: ReactNode }, { err: Error | null }> {
  state = { err: null as Error | null };
  static getDerivedStateFromError(err: Error) { return { err }; }
  render() {
    if (this.state.err) {
      return (
        <div style={{ padding: 40, color: 'var(--muted)', fontFamily: 'monospace', whiteSpace: 'pre-wrap' }}>
          <h2>console error</h2>
          <p>{String(this.state.err.message || this.state.err)}</p>
          <p style={{ color: 'var(--muted)' }}>reload the page to recover; details in the browser console (F12).</p>
        </div>
      );
    }
    return this.props.children;
  }
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </StrictMode>,
)
