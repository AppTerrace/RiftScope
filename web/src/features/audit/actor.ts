/** Who an audit entry names as its actor, for showing: the account's name or
 *  address as they are now. An entry keeps the account's id and not its
 *  address, so an account that is gone has neither: it is still a person's
 *  doing, and is not shown as the system's. "" where no account did it. */
export function actorLabel(e: {
  actor_name?: string;
  actor_email: string;
  actor_id?: string | null;
}): string {
  return e.actor_name || e.actor_email || (e.actor_id ? "A deleted account" : "");
}
