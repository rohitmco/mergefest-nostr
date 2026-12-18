import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { Relay } from "nostr-tools";
import { Composer } from "../src/components/Composer";
import { newSecretKey } from "../src/lib/keys";
import { FakeRelay } from "./fakeRelay";

describe("Composer", () => {
  it("keeps the draft but won't post while disconnected", async () => {
    const user = userEvent.setup();
    const relay = new FakeRelay();
    const secretKey = newSecretKey();
    const composer = (connected: boolean) => (
      <Composer relay={relay as unknown as Relay} secretKey={secretKey} connected={connected} />
    );
    const { rerender } = render(composer(true));
    const box = screen.getByLabelText("New post");
    const button = screen.getByRole("button", { name: "Post" });
    await user.type(box, "Quiz on");
    expect(button).toBeEnabled();
    expect(screen.queryByText(/You're offline/)).not.toBeInTheDocument();

    rerender(composer(false));
    expect(button).toBeDisabled();
    expect(screen.getByText(/You're offline/)).toBeInTheDocument();
    await user.type(box, " Friday");
    await user.click(button);
    expect(relay.published).toHaveLength(0);

    rerender(composer(true));
    expect(box).toHaveValue("Quiz on Friday");
    await user.click(button);
    expect(relay.published.map((event) => event.content)).toEqual(["Quiz on Friday"]);
    expect(box).toHaveValue("");
  });

});
