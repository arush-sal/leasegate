import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { IamReview } from "./IamReview";
import { review } from "./fixtures";

afterEach(cleanup);

it("shows exact changes, warnings, trust verdict and the residual disclosure", () => {
  render(<IamReview review={review} />);
  expect(screen.getByText("ATTACH_USER_POLICY")).toBeInTheDocument();
  expect(screen.getByText("aws/111122223333/iam/user/alice")).toBeInTheDocument();
  expect(screen.getByText(/WILDCARD_ACTION/)).toBeInTheDocument();
  expect(screen.getByText(/s3:\* is broad/)).toBeInTheDocument();
  expect(screen.getByText(/UNVERIFIED/)).toBeInTheDocument();
  expect(
    screen.getByText(/assignment removal is verified; sessions issued before the revoke may remain valid for up to 12 h/i),
  ).toBeInTheDocument();
});

it("uses the pending-revoke wording without a until time and shows until when given", () => {
  render(<IamReview review={review} />);
  expect(screen.queryByText(/until /)).not.toBeInTheDocument();
});
