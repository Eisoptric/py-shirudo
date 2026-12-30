import { Tooltip, TooltipTrigger, TooltipContent } from "@/components/ui/tooltip";
import { Button } from "@/components/ui/button";
import Icon from "./Icon.jsx";

export default function Stat({ href, icon, label, value, total, hint, tone = "" }) {
  return (
    <div className={`stat ${tone}`}>
      <div className="stat-label">
        <Icon name={icon} />{label}
        {hint && (
          <Tooltip>
            <TooltipTrigger asChild>
              <Button type="button" variant="ghost" size="icon-xs" className="stat-info" aria-label={hint}>
                <Icon name="info" size={14} />
              </Button>
            </TooltipTrigger>
            <TooltipContent sideOffset={6}>{hint}</TooltipContent>
          </Tooltip>
        )}
      </div>
      <a href={href} aria-label={`${label} ${value}${total != null ? ` / ${total}` : ""}`} className="stat-value">{value}{total != null && <small>/ {total}</small>}</a>
    </div>
  );
}
