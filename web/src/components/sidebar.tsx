// Compatibility shim. The sidebar was rebuilt in components/nav/sidebar.tsx
// and its single source of truth moved to navigation/sidebar.ts; this file
// keeps the original import path stable for App.tsx and the command palette.

export { NavSidebar as Sidebar } from "./nav/sidebar";
export type { ScreenKey } from "../navigation/sidebar";
