import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { ResidualNote } from "./ResidualNote";

afterEach(cleanup);

it("STS residual names the window, and until when known", () => {
  const { container } = render(<ResidualNote r={{ kind: "STS_SESSION", max_seconds: 3600, note: "", until: "2030-01-01T01:00:00Z" }} />);
  expect(screen.getByText(/may remain valid for up to 1h/)).toHaveTextContent(/\(until .+2030.*\)/);
  expect(container.querySelector("time")).toHaveAttribute("dateTime", "2030-01-01T01:00:00Z");
});

it("PROPAGATION residual is not described as session exposure", () => {
  render(<ResidualNote r={{ kind: "PROPAGATION", max_seconds: 60, note: "IAM is eventually consistent" }} />);
  expect(screen.getByText(/IAM is eventually consistent/)).toHaveTextContent(/up to 1m/);
  expect(screen.queryByText(/sessions issued/)).not.toBeInTheDocument();
});
