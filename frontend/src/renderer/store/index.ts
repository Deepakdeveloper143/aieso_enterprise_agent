import { create } from "zustand";
import type { Finding } from "../types";

interface AppState {
  organizationId: string;
  selectedFinding: Finding | null;
  sidebarCollapsed: boolean;
  setOrganizationId: (id: string) => void;
  setSelectedFinding: (finding: Finding | null) => void;
  toggleSidebar: () => void;
}

export const useAppStore = create<AppState>((set) => ({
  organizationId: "",
  selectedFinding: null,
  sidebarCollapsed: false,
  setOrganizationId: (id) => set({ organizationId: id }),
  setSelectedFinding: (finding) => set({ selectedFinding: finding }),
  toggleSidebar: () => set((s) => ({ sidebarCollapsed: !s.sidebarCollapsed })),
}));
