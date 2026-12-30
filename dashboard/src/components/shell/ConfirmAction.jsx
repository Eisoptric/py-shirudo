import { useEffect, useRef, useState } from "react";
import { useLang } from "../../i18n";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

// Each sheet owns its confirmation. Closing the sheet cancels any pending action.
export function useConfirmation() {
  const { lang } = useLang();
  const [prompt, setPrompt] = useState(null);
  const pending = useRef(null);
  useEffect(() => () => pending.current?.resolve(false), []);
  const ask = (title, description) =>
    new Promise((resolve) => {
      if (pending.current) return resolve(false);
      pending.current = { resolve, trigger: document.activeElement };
      setPrompt({ title, description });
    });
  const finish = (accepted) => {
    const action = pending.current;
    if (!action) return;
    pending.current = null;
    setPrompt(null);
    action.resolve(accepted);
    requestAnimationFrame(() => action.trigger?.focus());
  };
  const confirmation = prompt && (
    <AlertDialog
      open
      onOpenChange={(value) => {
        if (!value) finish(false);
      }}
    >
      <AlertDialogContent onCloseAutoFocus={(e) => e.preventDefault()}>
        <AlertDialogHeader>
          <AlertDialogTitle>{prompt.title}</AlertDialogTitle>
          <AlertDialogDescription>{prompt.description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{lang === "zh" ? "取消" : "Cancel"}</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => finish(true)}>
            {prompt.title}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
  return { ask, confirmation };
}
