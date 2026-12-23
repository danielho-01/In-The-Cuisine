import React from 'react';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { describe, test, expect, beforeEach, vi } from 'vitest';
import { RegisterPage } from '../RegisterPage';
import { authService } from '../../services/authService';

// Mock the auth service using Vitest's `vi`
vi.mock('../../services/authService');

describe('RegisterPage Component', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  test('renders all registration form fields', () => {
    render(<RegisterPage />);

    expect(screen.getByLabelText(/Full Name/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Email Address/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/UK Phone Number/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/^Password/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Confirm Password/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Register/i })).toBeInTheDocument();
  });

  test('shows validation errors when submitting empty form', async () => {
    render(<RegisterPage />);

    fireEvent.click(screen.getByRole('button', { name: /Register/i }));

    expect(await screen.findByText(/Full name is required/i)).toBeInTheDocument();
    expect(screen.getByText(/Email address is required/i)).toBeInTheDocument();
    expect(screen.getByText(/UK phone number is required/i)).toBeInTheDocument();
    expect(screen.getByText(/Password is required/i)).toBeInTheDocument();
  });

  test('validates UK phone number format', async () => {
    render(<RegisterPage />);

    fireEvent.change(screen.getByLabelText(/UK Phone Number/i), {
      target: { value: '123456' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Register/i }));

    expect(await screen.findByText(/Please enter a valid UK phone number/i)).toBeInTheDocument();
  });

  test('validates password confirmation mismatch', async () => {
    render(<RegisterPage />);

    fireEvent.change(screen.getByLabelText(/^Password/i), {
      target: { value: 'Password123' },
    });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), {
      target: { value: 'DifferentPassword' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Register/i }));

    expect(await screen.findByText(/Passwords do not match/i)).toBeInTheDocument();
  });

  test('handles successful registration submission', async () => {
    vi.mocked(authService.register).mockResolvedValueOnce({
      success: true,
      data: { id: '1', fullName: 'Jane Doe', email: 'jane@example.com', ukPhoneNumber: '07123456789', createdAt: '2026-01-01' },
    });

    render(<RegisterPage />);

    fireEvent.change(screen.getByLabelText(/Full Name/i), { target: { value: 'Jane Doe' } });
    fireEvent.change(screen.getByLabelText(/Email Address/i), { target: { value: 'jane@example.com' } });
    fireEvent.change(screen.getByLabelText(/UK Phone Number/i), { target: { value: '07123456789' } });
    fireEvent.change(screen.getByLabelText(/^Password/i), { target: { value: 'SecurePass123' } });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), { target: { value: 'SecurePass123' } });

    fireEvent.click(screen.getByRole('button', { name: /Register/i }));

    await waitFor(() => {
      expect(screen.getByText(/Registration Successful!/i)).toBeInTheDocument();
    });
  });

  test('handles API errors without losing user input details', async () => {
    vi.mocked(authService.register).mockResolvedValueOnce({
      success: false,
      message: 'Email is already registered.',
    });

    render(<RegisterPage />);

    const emailInput = screen.getByLabelText(/Email Address/i);
    fireEvent.change(screen.getByLabelText(/Full Name/i), { target: { value: 'Jane Doe' } });
    fireEvent.change(emailInput, { target: { value: 'existing@example.com' } });
    fireEvent.change(screen.getByLabelText(/UK Phone Number/i), { target: { value: '07123456789' } });
    fireEvent.change(screen.getByLabelText(/^Password/i), { target: { value: 'SecurePass123' } });
    fireEvent.change(screen.getByLabelText(/Confirm Password/i), { target: { value: 'SecurePass123' } });

    fireEvent.click(screen.getByRole('button', { name: /Register/i }));

    expect(await screen.findByText(/Email is already registered\./i)).toBeInTheDocument();
    // Verify that the email input retains the entered value
    expect(emailInput).toHaveValue('existing@example.com');
  });
});