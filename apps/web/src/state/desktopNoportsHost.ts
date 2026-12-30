import {
  DesktopNoportsHostStateSchema,
  type DesktopNoportsHostState,
} from "@t3tools/contracts/noports";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as AsyncResult from "effect/reactivity/AsyncResult";
import * as Atom from "effect/reactivity/Atom";

import { appAtomRegistry } from "~/rpc/atomRegistry";

class DesktopNoportsHostStateReadError extends Schema.TaggedError<DesktopNoportsHostStateReadError>()(
  "DesktopNoportsHostStateReadError",
  {},
) {}

type HostResult = AsyncResult.AsyncResult<
  DesktopNoportsHostState,
  DesktopNoportsHostStateReadError
>;
const decodeState = Schema.decodeUnknownOption(DesktopNoportsHostStateSchema);

// An initial read, a mutation response and broadcasts from other windows can arrive in any order.
export const desktopNoportsHostAtom: Atom.Writable<HostResult, DesktopNoportsHostState> =
  Atom.writable(
    (get): HostResult => {
      const bridge = window.desktopBridge;
      let active = true;
      const accept = (value: unknown) => {
        if (!active) return false;
        const parsed = decodeState(value);
        if (Option.isNone(parsed)) return false;
        get.registry.set(desktopNoportsHostAtom, parsed.value);
        return true;
      };
      const failed = () => {
        if (active && get.registry.get(desktopNoportsHostAtom)._tag !== "Success") {
          get.setSelf(AsyncResult.fail(new DesktopNoportsHostStateReadError()));
        }
      };
      const unsubscribe = bridge?.onNoportsHostStateChanged?.(accept);
      get.addFinalizer(() => {
        active = false;
        unsubscribe?.();
      });
      if (!bridge?.getNoportsHostState)
        return AsyncResult.fail(new DesktopNoportsHostStateReadError());
      void bridge.getNoportsHostState().then((value) => {
        if (!accept(value)) failed();
      }, failed);
      return AsyncResult.initial(true);
    },
    (ctx, next: DesktopNoportsHostState) => {
      const current = ctx.get(desktopNoportsHostAtom);
      if (current._tag !== "Success" || next.revision > current.value.revision) {
        ctx.setSelf(AsyncResult.success(next));
      }
    },
  ).pipe(Atom.withLabel("desktop:noports-host-state"));

export function setDesktopNoportsHostState(value: DesktopNoportsHostState): void {
  const parsed = decodeState(value);
  if (Option.isSome(parsed)) appAtomRegistry.set(desktopNoportsHostAtom, parsed.value);
  else appAtomRegistry.refresh(desktopNoportsHostAtom);
}
