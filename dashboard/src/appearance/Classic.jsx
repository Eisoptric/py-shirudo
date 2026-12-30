// A clean checkout has no personal artwork. Keep the classic UI fully usable.
export function AppearanceProvider({ children }) {
  return children;
}
export const AppearanceSettings = null;
export function NightSky() {
  return null;
}
export function DashboardBackdrop() {
  return null;
}
export function DrillBackdrop({ children }) {
  return children;
}
