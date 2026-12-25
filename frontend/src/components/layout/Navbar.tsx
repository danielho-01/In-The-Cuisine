import { Link } from 'react-router-dom';

import { useAuth } from '../../hooks/useAuth';
import { LogoutButton } from '../auth/LogoutButton';

export function Navbar() {
  const {
    user,
    isAuthenticated,
    isLoading,
  } = useAuth();

  return (
    <nav className="navbar">
      <Link to="/" className="navbar-brand">
        In The Cuisine
      </Link>

      <div className="navbar-actions">
        {isLoading ? (
          <span>Checking session...</span>
        ) : isAuthenticated ? (
          <>
            <span>Welcome, {user?.name}</span>
            <LogoutButton />
          </>
        ) : (
          <Link to="/login">Login</Link>
        )}
      </div>
    </nav>
  );
}