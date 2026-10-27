import { createContext } from "react";
import type { UseQueryResult } from "@tanstack/react-query";

import type { Me } from "@/lib/types";

export interface AuthValue {
  user: Me | null;
  isLoading: boolean;
  can: (permission: string) => boolean;
  refetch: UseQueryResult["refetch"];
  logout: () => Promise<void>;
}

export const AuthContext = createContext<AuthValue | null>(null);
