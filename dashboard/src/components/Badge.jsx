import { Badge as StatusBadge } from "@/components/ui/badge";
export default function Badge({ tone = "idle", children }) {
  return <StatusBadge variant="secondary" className={`badge ${tone}`}>{children}</StatusBadge>;
}
