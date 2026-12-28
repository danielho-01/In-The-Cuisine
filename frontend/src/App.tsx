// frontend/src/App.tsx

import { Routes, Route, Navigate } from "react-router-dom";
import LoginPage from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import DashboardPage from "./pages/DashboardPage";
import { AuthCallback } from "./pages/auth/AuthCallback";
import { Navbar } from './components/layout/Navbar';

export default function App() {
  return (
    <>
      <Navbar />
      
      <Routes>
        {/* Redirect root URL to the login page */}
        <Route path="/" element={<Navigate to="/login" replace />} />
        
        <Route path="/login" element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        
        {/* Social Authentication Callback Route */}
        <Route path="/auth/social/callback/:provider" element={<AuthCallback />} />
      </Routes>
    </>
  );
}