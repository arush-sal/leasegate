import { BrowserRouter } from "react-router";
import { AppRoutes } from "@/app/routes";
import { SessionProvider } from "@/app/session";
import { Toaster } from "@/components/ui/toast";
import { TooltipProvider } from "@/components/ui/tooltip";

export default function App() {
  return (
    <BrowserRouter>
      <TooltipProvider delayDuration={300}>
        <SessionProvider>
          <AppRoutes />
        </SessionProvider>
        <Toaster />
      </TooltipProvider>
    </BrowserRouter>
  );
}
