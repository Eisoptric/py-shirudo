import { useRef } from "react";
import { useLang } from "../../i18n";
import { Button } from "@/components/ui/button";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import Icon from "../Icon";

export default function SheetPanel({ title, description, kind = "", children, onClose }) {
  const { t } = useLang();
  const opener = useRef(document.activeElement);
  return (
    <Sheet
      open
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <SheetContent
        className={`drawer ${kind}`}
        showCloseButton={false}
        onCloseAutoFocus={(event) => {
          event.preventDefault();
          const previous = opener.current;
          (previous?.isConnected && previous !== document.body
            ? previous
            : document.querySelector(".toggle-nav")
          )?.focus();
        }}
      >
        <SheetHeader className="drawer-header">
          <div>
            <SheetTitle>{title}</SheetTitle>
            <SheetDescription className={description ? "drawer-intro" : "sr-only"}>
              {description || title}
            </SheetDescription>
          </div>
          <SheetClose asChild>
            <Button variant="ghost" size="icon-sm" aria-label={t("close")}>
              <Icon name="close" />
            </Button>
          </SheetClose>
        </SheetHeader>
        <div className="drawer-content">{children}</div>
      </SheetContent>
    </Sheet>
  );
}
