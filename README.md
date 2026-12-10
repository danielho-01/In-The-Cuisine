# In-The-Cuisine

A delivery app project made for ITC python November batch

## 1. Overview

The workspace covers an end-to-end food delivery web application built with React (frontend), FastAPI (backend), PostgreSQL / Alembic (database & migrations), and Apache Kafka (asynchronous event handling for orders, payments, and delivery status progression).

## 2. Epic Breakdown

### Epic 1: Sign Up, Login, and Profile

**Objective**: Enable customer account creation, dual authentication (email/password & Google OAuth), session persistence with JWT tokens, account security, and profile management.

**Dependencies**: Independent; Epic 2 and Epic 3 depend on this authentication and profile foundation.

| Work Item Key & Summary                                                                                                     | Type  | Focus / Acceptance Criteria                                                                                                       |
| --------------------------------------------------------------------------------------------------------------------------- | ----- | --------------------------------------------------------------------------------------------------------------------------------- |
| SCRUM-58: Create users table with Alembic migrationTo Do — Create users table with Alembic migration                        | Story | Alembic database migration script creating users table with unique email, hashed password, name, phone, Google ID, and timestamp. |
| SCRUM-18: Customer signs up with emailTo Do — Customer signs up with email                                                  | Story | Form validation (UK phone 07..., strong password), duplicate email detection, returns 201 without password.                       |
| SCRUM-24: Customer logs in with email and passwordTo Do — Customer logs in with email and password                          | Story | Credential validation, generic failure messages, rate-limiting (5 failed tries/min).                                              |
| SCRUM-26: Customer logs in with GoogleTo Do — Customer logs in with Google                                                  | Story | Google OAuth 2.0 integration, backend token verification, automatic account linking for existing emails.                          |
| SCRUM-27: Customer stays logged in and can log outTo Do — Customer stays logged in and can log out                          | Story | Short-lived access tokens (15m), refresh tokens (7d), quiet token rotation, server-side revocation on logout.                     |
| SCRUM-30: Every page knows which customer is logged inTo Do — Every page knows which customer is logged in                  | Story | Global auth state management (get_current_user), protecting private routes (Cart, Orders, Profile).                               |
| SCRUM-35: Customer views and edits their profileTo Do — Customer views and edits their profile                              | Story | View/edit customer full name, phone number, and delivery address (email is immutable login key).                                  |
| SCRUM-39: Customer returns to the same page after logging inTo Do — Customer returns to the same page after logging in      | Story | Preserve redirect destination after login/signup (e.g., returning to Cart with pre-selected item).                                |
| SCRUM-50: Customer resets a forgotten password with an email codeTo Do — Customer resets forgotten password with email code | Story | Password recovery using a 6-digit one-time code (10m expiry, Mailpit test runner, hashed in DB).                                  |
| SCRUM-45: Protect the login and API from misuse (rate limit, CORS, CSRF)To Do — Protect login and API from misuse           | Story | Security hardening: Rate limiting (login 5/min, signup 3/min), CORS headers, CSRF token validation, HSTS, X-Content-Type-Options. |
| SCRUM-41: Set up Docker Compose and Jenkins pipelineTo Do — Set up Docker Compose and Jenkins pipeline                      | Story | Single-command local environment (docker compose up --build), automated CI/CD pipeline (pytest, build, OWASP check).              |
| SCRUM-28: Store payment detailsTo Do — Store payment details                                                                | Story | Customer payment method storage for faster future checkout.                                                                       |
| SCRUM-34: Delete my accountTo Do — Delete my account                                                                        | Story | Account deletion and customer data purge / anonymization.                                                                         |
| SCRUM-51: View order historyTo Do — View order history                                                                      | Story | Customer dashboard displaying historical placed orders.                                                                           |

### Epic 2: Restaurants and Menus

**Objective**: Enable customer discovery of local restaurants and dishes, including categorical and dietary filtering, ratings, menu displays, and item details.

| Work Item Key & Summary                                                                                  | Type  | Focus / Acceptance Criteria                                                            |
| -------------------------------------------------------------------------------------------------------- | ----- | -------------------------------------------------------------------------------------- |
| SCRUM-19: Create databaseTo Do — Create database                                                         | Task  | Core relational schema for Customer, Restaurant, Food menus, and Dietary requirements. |
| SCRUM-25: Enter location to see available restaurantsTo Do — Enter location to see available restaurants | Story | Location-based discovery of active restaurants and delivery radiuses.                  |
| SCRUM-42: Search by restaurant nameTo Do — Search by restaurant name                                     | Story | Free-text search functionality for restaurant discovery.                               |
| SCRUM-44: See current open restaurantsTo Do — See current open restaurants                               | Story | Real-time opening/closing hour status indicators for restaurants.                      |
| SCRUM-31: Sort restaurants by user ratingsTo Do — Sort restaurants by user ratings                       | Story | Ranking and sorting algorithms based on user reviews/ratings.                          |
| SCRUM-23: Filter by dietary requirementsTo Do — Filter by dietary requirements                           | Story | Dietary filters (e.g., Vegetarian, Vegan, Halal).                                      |
| SCRUM-43: Display Food CategoriesTo Do — Display Food Categories                                         | Task  | Structured menu categorization (Starters, Mains, Desserts, Drinks, etc.).              |
| SCRUM-32: Display Food Menu ItemsTo Do — Display Food Menu Items                                         | Task  | Restaurant menu listing view.                                                          |
| SCRUM-38: Display Food ImagesTo Do — Display Food Images                                                 | Task  | Image rendering support for individual menu offerings.                                 |
| SCRUM-40: Display Food PricesTo Do — Display Food Prices                                                 | Task  | Clear item pricing and currency formatting across menu listings.                       |
| SCRUM-54: Show Food Availability & Search Food ItemsTo Do — Show Food Availability & Search Food Items   | Task  | Real-time stock/availability flags and search by dish name.                            |
| SCRUM-55: Filter Food ItemsTo Do — Filter Food Items                                                     | Task  | Multi-facet filtering on dishes (dietary requirements, cuisine types).                 |
| SCRUM-56: Display Food RatingsTo Do — Display Food Ratings                                               | Task  | Customer ratings and review badges on specific dishes.                                 |
| SCRUM-57: Display popular food itemsTo Do — Display popular food items                                   | Task  | "Trending / Frequently Ordered" section for menu recommendations.                      |

### Epic 3: Checkout

**Objective**: Manage cart lifecycle, single-restaurant cart constraints, address/phone pre-fill, mock payment execution, and event-driven order processing via Kafka.

**Dependencies**: Depends on Epic 1 (login check, profile delivery info) and Epic 2 (menu items and seed data).

| Work Item Key & Summary                                                                                          | Type  | Focus / Acceptance Criteria                                                                                                                        |
| ---------------------------------------------------------------------------------------------------------------- | ----- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| SCRUM-22: Customer adds dishes to the cartTo Do — Customer adds dishes to the cart                               | Story | Add/remove items, quantity adjustments, single-restaurant enforcement (returns 409 Conflict if crossing restaurants), DB-backed cart (cart_items). |
| SCRUM-46: Add duplicate items to cartTo Do — Add duplicate items to cart                                         | Story | Ability to add multiple quantities of the same item seamlessly.                                                                                    |
| SCRUM-47: Cart Total updatedTo Do — Cart Total updated                                                           | Story | Real-time calculation of item subtotals, taxes, and cart total upon change.                                                                        |
| SCRUM-36: Add a different location to be delivered toTo Do — Add a different location to be delivered to         | Story | Ability to override profile address with an alternate delivery address at checkout.                                                                |
| SCRUM-48: Payment confirmationTo Do — Payment confirmation                                                       | Story | Visual and programmatic confirmation once payment succeeds.                                                                                        |
| SCRUM-49: Order StatusTo Do — Order Status                                                                       | Story | Live order status tracking across stages: Placed → Paid → Preparing → Out for delivery → Delivered.                                                |
| SCRUM-52: Cancel and refundTo Do — Cancel and refund                                                             | Story | Order cancellation and refund flow if delivery window exceeds thresholds.                                                                          |
| SCRUM-53: Notifications - on-screen, email, SMS, whatsappTo Do — Notifications (on-screen, email, SMS, whatsapp) | Story | Multi-channel customer notifications triggered at each order lifecycle milestone.                                                                  |

## 3. Key Architecture & Technical Patterns

1. Asynchronous Architecture: Kafka handles order orchestration. Placing an order emits order_placed, consumed by a payment worker (with 3 retries and dead-letter queue) and a status progression worker (simulating delivery transitions every 30s).

2. Authentication & Session: Stateless JWT access tokens (15 minutes) paired with stateful refresh tokens (7 days) stored in the database for instant revocation.

3. Database & Migrations: Version-controlled database schema using Alembic (alembic upgrade head executed on container startup).

4. Single-Restaurant Cart Enforcement: Enforced both on frontend and API layer (409 Conflict) to ensure orders do not bridge multiple food vendors
