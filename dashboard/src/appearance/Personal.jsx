// Reuse the personal edition's UI layer only. Requests, roles and data live in
// the main app. Vite gives artwork content-hashed URLs in the Operator build.
import { useLang } from "@/i18n";
import { Card, CardTitle, CardDescription } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Palette } from "lucide-react";
import { createContext, useContext, useEffect, useLayoutEffect, useState } from "react";
import { normalizeStyle, rememberedStyle, rememberStyle, styleKey } from "./preferences";
import { scenes } from "@personal/scenes";
import login from "/art/login.webp";
import watch from "/art/watch.webp";
import archive from "/art/archive.webp";
import guard from "/art/guard.webp";
import chess from "/art/chess.webp";
import "@personal/illustrated.css";
import "./personal.css";

const Appearance = createContext(null);
const useAppearance = () => useContext(Appearance);

export function AppearanceProvider({ children }) {
  const [style, setStyle] = useState(rememberedStyle);

  useLayoutEffect(() => {
    document.documentElement.dataset.appearance = style;
  }, [style]);

  useEffect(() => {
    function sync(event) {
      if (event.key === styleKey || event.key === null) setStyle(normalizeStyle(event.newValue));
    }
    window.addEventListener("storage", sync);
    return () => window.removeEventListener("storage", sync);
  }, []);

  function choose(next) {
    setStyle(next);
    rememberStyle(next);
  }
  return (
    <Appearance.Provider value={{ illustrated: style === "illustrated", choose }}>
      {children}
    </Appearance.Provider>
  );
}

export function AppearanceSettings() {
  const { lang } = useLang();
  const { illustrated, choose } = useAppearance();
  const zh = lang === "zh";
  return (
    <Card className="panel appearance-settings">
      <div>
        <CardTitle id="appearance-title">
          <Palette size={18} aria-hidden="true" />{zh ? "外觀" : "Appearance"}
        </CardTitle>
        <CardDescription>
          {zh ? "立即套用，自動儲存在這個瀏覽器。" : "Applied instantly and saved in this browser."}
        </CardDescription>
      </div>
      <RadioGroup
        className="appearance-choices flex"
        aria-labelledby="appearance-title"
        value={illustrated ? "illustrated" : "classic"}
        onValueChange={choose}
      >
        <Label>
          <img src="/sky.webp" alt="" />
          {zh ? "原版" : "Classic"}
          <RadioGroupItem value="classic" />
        </Label>
        <Label>
          <img src={watch} alt="" />
          {zh ? "AI 娘" : "AI companions"}
          <RadioGroupItem value="illustrated" />
        </Label>
      </RadioGroup>
    </Card>
  );
}

const images = { login, watch, archive, guard, chess };
const pages = { ...scenes, reports: "archive" };

export function NightSky() {
  const { illustrated } = useAppearance();
  return (
    illustrated && (
      <div className="night-sky" aria-hidden="true">
        <img src={login} alt="" fetchPriority="high" />
        <img src={login} alt="" />
      </div>
    )
  );
}

export function DashboardBackdrop({ page }) {
  const { illustrated } = useAppearance();
  const scene = pages[page];
  if (!illustrated || !images[scene] || page === "redteam") return null;
  return (
    <div className="backdrop-art" data-art-page={page} aria-hidden="true">
      <img key={scene} src={images[scene]} alt="" fetchPriority="high" />
    </div>
  );
}

export function DrillBackdrop({ children }) {
  const { illustrated } = useAppearance();
  return illustrated ? <img className="chess-art" src={chess} alt="" /> : children;
}
