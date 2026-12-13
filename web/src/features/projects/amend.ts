/* How a switch of a project's Settings asks for an amendment of the
   project's authorization: the Settings tab provides the opener, and a
   switch the record does not cover calls it with its technique. */
import { createContext, useContext } from "react";

import type { Technique } from "./authorization";

const AmendContext = createContext<(permit: Technique[]) => void>(() => {});

export const AmendProvider = AmendContext.Provider;

/** Opens the amendment with these techniques already ticked as permitted. */
export const useAmend = () => useContext(AmendContext);
