export default function Badge({ tone = "idle", children }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}
