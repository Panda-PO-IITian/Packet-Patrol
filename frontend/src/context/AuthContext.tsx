import { portfolio } from '../lib/portfolio';
import { useQueryClient } from '@tanstack/react-query';
import React, { createContext, useContext, useState, useEffect } from 'react';
import { User, UserRole } from '../types';
import { loginUser, logoutUser, fetchCurrentUser } from '../lib/api';

interface AuthContextType {
  user: User | null;
  role: UserRole | null;
  isLead: boolean;
  isAnalyst: boolean;
  isAuthenticated: boolean;
  login: (username: string, password: string) => Promise<User>;
  logout: () => Promise<void>;
  updateUser: (updatedUser: User) => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const STORAGE_KEY = 'packetpatrol_user';
const TOKEN_KEY = 'packetpatrol_token';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<User | null>(null);
  const [restoring, setRestoring] = useState(() => !portfolio && !!sessionStorage.getItem(TOKEN_KEY));

  useEffect(() => {
    if (portfolio || !sessionStorage.getItem(TOKEN_KEY)) return;
    let active = true;
    fetchCurrentUser()
      .then(profile => { if (active) setUser(profile); })
      .catch(() => {
        if (active) {
          sessionStorage.removeItem(TOKEN_KEY);
          sessionStorage.removeItem(STORAGE_KEY);
          queryClient.clear();
        }
      })
      .finally(() => { if (active) setRestoring(false); });
    return () => { active = false; };
  }, [queryClient]);

  if (restoring) return <main className="p-8" role="status">Checking your session…</main>;

  const login = async (username: string, password: string): Promise<User> => {
    const res = await loginUser(username, password);
    queryClient.clear();
    setUser(res.user);
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(res.user));
    sessionStorage.setItem(TOKEN_KEY, res.access_token);
    return res.user;
  };

  const updateUser = (updatedUser: User) => {
    setUser(updatedUser);
    sessionStorage.setItem(STORAGE_KEY, JSON.stringify(updatedUser));
  };

  const logout = async () => {
    try {
      await logoutUser();
    } finally {
      queryClient.clear();
      setUser(null);
      sessionStorage.removeItem(STORAGE_KEY);
      sessionStorage.removeItem(TOKEN_KEY);
      localStorage.removeItem(STORAGE_KEY);
      localStorage.removeItem(TOKEN_KEY);
    }
  };

  const role = user?.role || null;
  const isLead = role === 'LEAD';
  const isAnalyst = role === 'ANALYST';

  return (
    <AuthContext.Provider
      value={{
        user,
        role,
        isLead,
        isAnalyst,
        isAuthenticated: !!user,
        login,
        logout,
        updateUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextType {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
