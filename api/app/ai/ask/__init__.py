"""Ask: a question about a project, answered from its stored records.

A person asks in words ("which functions were never asked as the second
account?"); the installation's own model reads the project with the read
tools of the tool layer (app/agent_tools), as that person, and answers. This
package is that, in five parts:

- ``rules``      whether a model may answer here and now, and which
  (the mode, the licence, the AI level, the month's cap, the air gap);
- ``front``      Ask as a front of the tool layer: read tools only, one
  project only, and what a design document says held back where it must be;
- ``prompt``     what the model is handed;
- ``loop``       the exchange, inside its caps;
- ``citations``  the check of every record an answer names;
- ``service``    one question from end to end, and what is kept of it.

What holds, and where it is held:

- **Nothing an answer says does anything.** The model has read tools and
  nothing else (front.py); the exchange calls nothing but them (loop.py). A
  suggestion is data on the answer; a person turns it into a proposal, and
  another decision approves that.
- **A model's word is never a finding.** An answer is text shown to the
  person who asked. It writes to no record.
- **Text from a target is data.** The tool layer masks and fences it before
  this package sees it; the rules the model is given say so once more, and
  a reference a page talked the model into is still held to the check.
- **Leaving the installation is a switch, and it is recorded.** The model
  is the one an administrator configured; a hosted one is refused where the
  installation is air-gapped; each question is a line of the audit log and
  a row of the oversight record, with whether what was read left.
- **One set of rights.** Every tool call is the asker's own call.
"""

from app.ai.ask.service import (
    NoSuchConversation,
    NotAvailable,
    TooManyQuestions,
    ask,
    conversation,
    conversations,
    delete,
    preview,
)

__all__ = [
    "NoSuchConversation",
    "NotAvailable",
    "TooManyQuestions",
    "ask",
    "conversation",
    "conversations",
    "delete",
    "preview",
]
