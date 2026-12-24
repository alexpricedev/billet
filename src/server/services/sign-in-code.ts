import { guardPool } from "../utils/sql-guard";
import { proveAddress, spendSignInCode } from "./auth";
import { db } from "./database";
import { confirmPendingIdentity } from "./identities";

export type RedeemCodeResult =
  | { kind: "signed-in"; userId: string }
  // No live code of this browser's matches. Deliberately also the answer when
  // it has no live code at all: whoever is typing isn't told whether the link
  // has been opened yet.
  | { kind: "wrong" }
  // That was the last try, and the code is now dead.
  | { kind: "used-up" };

/**
 * Spend the code a link showed in another browser, and finish what the link
 * would have done in this one. Returns the user to sign in; the controller
 * issues the session.
 *
 * Its own module because it needs both halves: `auth.ts` owns the code and
 * `identities.ts` owns what an `identity_code` confirms, and the second already
 * imports the first.
 *
 * One transaction, so a failure while confirming doesn't burn the code. A wrong
 * code returns rather than throws, so the attempt it counted is kept.
 */
export const redeemSignInCode = async (
  code: string,
  browserHash: string,
): Promise<RedeemCodeResult> =>
  db.begin(async (tx): Promise<RedeemCodeResult> => {
    const sql = guardPool(tx);

    const spent = await spendSignInCode(code, browserHash, sql);
    if (spent.kind !== "spent") return spent;

    const userId =
      spent.type === "identity_code"
        ? await confirmPendingIdentity(spent.userId, sql)
        : ((await proveAddress(spent.userId, sql))?.id ?? null);

    return userId ? { kind: "signed-in", userId } : { kind: "wrong" };
  });
