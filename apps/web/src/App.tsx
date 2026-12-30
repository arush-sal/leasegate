import { BrowserRouter } from "react-router";
import { AppRoutes } from "@/app/routes";
import { SessionProvider } from "@/app/session";
import { Toaster } from "@/components/ui/toast";

export default function App() {
  return (
    <BrowserRouter>
      <SessionProvider>
        <AppRoutes />
      </SessionProvider>
      <Toaster />
    </BrowserRouter>
  );
}
