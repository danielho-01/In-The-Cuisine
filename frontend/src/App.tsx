// src/App.tsx
import { useMemo, useState } from "react";
import "./App.css";

type DietTag = "Vegan" | "Vegetarian" | "Halal";
type DietaryFilter = "All" | DietTag;

interface MenuItem {
  id: number;
  name: string;
  description: string;
  price: number;
  tags: DietTag[];
  popular?: boolean;
}

interface Restaurant {
  id: number;
  name: string;
  cuisine: string;
  rating: number;
  reviews: number;
  time: string;
  fee: number;
  open: boolean;
  image: string;
  menu: MenuItem[];
}

interface CartItem extends MenuItem {
  quantity: number;
}

const restaurants: Restaurant[] = [
  {
    id: 1,
    name: "The Green Fork",
    cuisine: "Healthy · Bowls · Vegan",
    rating: 4.8,
    reviews: 324,
    time: "20–30 min",
    fee: 1.49,
    open: true,
    image:
      "https://images.unsplash.com/photo-1512621776951-a57141f2eefd?auto=format&fit=crop&w=1000&q=85",
    menu: [
      {
        id: 101,
        name: "Harvest Power Bowl",
        description: "Roasted squash, quinoa, avocado, and tahini dressing.",
        price: 12.5,
        tags: ["Vegan", "Vegetarian"],
        popular: true,
      },
      {
        id: 102,
        name: "Crispy Tofu Wrap",
        description: "Golden tofu, crunchy greens, and a bright herb sauce.",
        price: 10.25,
        tags: ["Vegan", "Vegetarian"],
      },
      {
        id: 103,
        name: "Green Goddess Salad",
        description: "Seasonal greens, cucumber, edamame, and citrus.",
        price: 9.75,
        tags: ["Vegan", "Vegetarian"],
      },
    ],
  },
  {
    id: 2,
    name: "Little Napoli",
    cuisine: "Italian · Pizza · Pasta",
    rating: 4.7,
    reviews: 518,
    time: "25–35 min",
    fee: 1.99,
    open: true,
    image:
      "https://images.unsplash.com/photo-1579751626657-72bc17010498?auto=format&fit=crop&w=1000&q=85",
    menu: [
      {
        id: 201,
        name: "Margherita Pizza",
        description: "Tomato, mozzarella, basil, and a crisp sourdough base.",
        price: 13.5,
        tags: ["Vegetarian"],
        popular: true,
      },
      {
        id: 202,
        name: "Creamy Wild Mushroom Pasta",
        description: "Pappardelle, woodland mushrooms, and parmesan.",
        price: 14.25,
        tags: ["Vegetarian"],
      },
      {
        id: 203,
        name: "Roasted Pepper Pizza",
        description: "Sweet peppers, olives, mozzarella, and oregano.",
        price: 14,
        tags: ["Vegetarian"],
      },
    ],
  },
  {
    id: 3,
    name: "Spice & Soul",
    cuisine: "Indian · Curry · Halal",
    rating: 4.9,
    reviews: 206,
    time: "30–40 min",
    fee: 0.99,
    open: true,
    image:
      "https://images.unsplash.com/photo-1603894584373-5ac82b2ae398?auto=format&fit=crop&w=1000&q=85",
    menu: [
      {
        id: 301,
        name: "Butter Chicken",
        description: "Tandoori chicken in a gently spiced tomato cream sauce.",
        price: 15.5,
        tags: ["Halal"],
        popular: true,
      },
      {
        id: 302,
        name: "Chana Masala",
        description: "Chickpeas simmered with warming spices and tomato.",
        price: 12,
        tags: ["Vegan", "Vegetarian", "Halal"],
      },
      {
        id: 303,
        name: "Paneer Tikka",
        description: "Charred paneer, peppers, and cooling mint chutney.",
        price: 13.5,
        tags: ["Vegetarian", "Halal"],
      },
    ],
  },
  {
    id: 4,
    name: "Seoul Kitchen",
    cuisine: "Korean · Rice bowls · Street food",
    rating: 4.6,
    reviews: 187,
    time: "20–30 min",
    fee: 1.49,
    open: true,
    image:
      "https://images.unsplash.com/photo-1553163147-622ab57be1c7?auto=format&fit=crop&w=1000&q=85",
    menu: [
      {
        id: 401,
        name: "Tofu Bibimbap",
        description: "Rice, crisp vegetables, tofu, and gochujang sauce.",
        price: 13,
        tags: ["Vegan", "Vegetarian"],
        popular: true,
      },
      {
        id: 402,
        name: "Crispy Chicken Bowl",
        description: "Korean-style chicken, rice, pickles, and sesame.",
        price: 14.5,
        tags: [],
      },
      {
        id: 403,
        name: "Kimchi Fried Rice",
        description: "Wok-fried rice with kimchi, spring onion, and sesame.",
        price: 11.5,
        tags: ["Vegan", "Vegetarian"],
      },
    ],
  },
];

const filters: DietaryFilter[] = ["All", "Vegan", "Vegetarian", "Halal"];

function money(value: number): string {
  return new Intl.NumberFormat("en-GB", {
    style: "currency",
    currency: "GBP",
  }).format(value);
}

export default function App() {
  const [query, setQuery] = useState<string>("");
  const [filter, setFilter] = useState<DietaryFilter>("All");
  const [selected, setSelected] = useState<Restaurant | null>(null);
  const [cart, setCart] = useState<CartItem[]>([]);
  const [cartRestaurant, setCartRestaurant] = useState<Restaurant | null>(null);
  const [cartOpen, setCartOpen] = useState<boolean>(false);
  const [notice, setNotice] = useState<string>("");

  const visibleRestaurants = useMemo(() => {
    const term = query.trim().toLowerCase();

    return restaurants.filter((restaurant) => {
      const matchesText =
        !term ||
        restaurant.name.toLowerCase().includes(term) ||
        restaurant.cuisine.toLowerCase().includes(term) ||
        restaurant.menu.some((item) =>
          item.name.toLowerCase().includes(term),
        );

      const matchesDiet =
        filter === "All" ||
        restaurant.menu.some((item) => item.tags.includes(filter));

      return matchesText && matchesDiet;
    });
  }, [query, filter]);

  const itemCount = cart.reduce((sum, item) => sum + item.quantity, 0);
  const subtotal = cart.reduce(
    (sum, item) => sum + item.price * item.quantity,
    0,
  );
  const deliveryFee = cartRestaurant?.fee ?? 0;

  function addItem(restaurant: Restaurant, food: MenuItem): void {
    if (cartRestaurant && cartRestaurant.id !== restaurant.id) {
      const replace = window.confirm(
        `Your cart contains items from ${cartRestaurant.name}. Start a new cart with ${restaurant.name}?`,
      );
      if (!replace) return;
      setCart([]);
    }

    setCartRestaurant(restaurant);
    setCart((current) => {
      const existing = current.find((item) => item.id === food.id);

      return existing
        ? current.map((item) =>
            item.id === food.id
              ? { ...item, quantity: item.quantity + 1 }
              : item,
          )
        : [...current, { ...food, quantity: 1 }];
    });

    setNotice(`${food.name} added to your cart`);
    window.setTimeout(() => setNotice(""), 2200);
  }

  function changeQuantity(id: number, amount: number): void {
    setCart((current) =>
      current
        .map((item) =>
          item.id === id
            ? { ...item, quantity: item.quantity + amount }
            : item,
        )
        .filter((item) => item.quantity > 0),
    );
  }

  function openRestaurant(restaurant: Restaurant): void {
    setSelected(restaurant);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <div className="app">
      <header className="topbar">
        <button
          className="brand"
          onClick={() => setSelected(null)}
          aria-label="Go home"
        >
          <span className="brand-mark">i</span>
          <span>
            in the <strong>cuisine</strong>
          </span>
        </button>

        <div className="delivery-location">
          <span className="pin">⌖</span>
          <span>
            <small>Delivering to</small>
            <strong>London, UK</strong>
          </span>
          <span className="chevron">⌄</span>
        </div>

        <nav className="nav-links" aria-label="Main navigation">
          <button onClick={() => setSelected(null)}>Discover</button>
          <button
            onClick={() =>
              setNotice("Sign-in will connect to the authentication API.")
            }
          >
            Sign in
          </button>
        </nav>

        <button className="cart-button" onClick={() => setCartOpen(true)}>
          <span>Bag</span>
          <span className="cart-count">{itemCount}</span>
        </button>
      </header>

      {selected ? (
        <main className="menu-page">
          <button className="back-link" onClick={() => setSelected(null)}>
            ← All restaurants
          </button>

          <section className="restaurant-banner">
            <img src={selected.image} alt="" />
            <div className="banner-shade" />
            <div className="banner-copy">
              <span className="eyebrow">LOCAL FAVOURITE</span>
              <h1>{selected.name}</h1>
              <p>{selected.cuisine}</p>
              <div className="banner-meta">
                <span>
                  ★ {selected.rating}{" "}
                  <small>({selected.reviews} reviews)</small>
                </span>
                <span>◷ {selected.time}</span>
                <span>Delivery {money(selected.fee)}</span>
              </div>
            </div>
          </section>

          <div className="menu-heading">
            <div>
              <span className="eyebrow">MADE FRESH, JUST FOR YOU</span>
              <h2>Today’s menu</h2>
            </div>
            <span className="open-pill">● Open now</span>
          </div>

          <div className="food-list">
            {selected.menu.map((food) => (
              <article className="food-row" key={food.id}>
                <div className="food-info">
                  {food.popular && (
                    <span className="popular-label">
                      ★ CUSTOMER FAVOURITE
                    </span>
                  )}
                  <h3>{food.name}</h3>
                  <p>{food.description}</p>
                  <div className="tag-row">
                    {food.tags.map((tag) => (
                      <span className="diet-tag" key={tag}>
                        {tag}
                      </span>
                    ))}
                  </div>
                  <strong className="food-price">{money(food.price)}</strong>
                </div>

                <button
                  className="add-food"
                  onClick={() => addItem(selected, food)}
                  aria-label={`Add ${food.name} to cart`}
                >
                  <span
                    className="food-photo"
                    style={{ backgroundImage: `url(${selected.image})` }}
                  />
                  <span className="plus">+</span>
                </button>
              </article>
            ))}
          </div>
        </main>
      ) : (
        <main>
          <section className="hero">
            <div className="hero-content">
              <span className="eyebrow">
                GOOD FOOD, RIGHT AROUND THE CORNER
              </span>
              <h1>
                Something
                <br />
                delicious is <em>nearby.</em>
              </h1>
              <p>
                Find the local places and dishes you’ll want to come back to.
              </p>

              <label className="search-box">
                <span>⌕</span>
                <input
                  value={query}
                  onChange={(event) => setQuery(event.target.value)}
                  placeholder="Search restaurants or dishes"
                  aria-label="Search restaurants or dishes"
                />
                <span className="search-hint">⌘ K</span>
              </label>
            </div>

            <div className="hero-image">
              <img
                src="https://images.unsplash.com/photo-1547592180-85f173990554?auto=format&fit=crop&w=1200&q=85"
                alt="A colourful meal with fresh vegetables"
              />
              <div className="image-note">
                <span>✦</span> Fresh picks, close by
              </div>
            </div>
            <span className="hero-decoration">✳</span>
          </section>

          <section className="discover-section">
            <div className="section-heading">
              <div>
                <span className="eyebrow">A LITTLE OF EVERYTHING</span>
                <h2>Find your next favourite</h2>
              </div>
              <span className="result-count">
                {visibleRestaurants.length} places nearby
              </span>
            </div>

            <div className="filter-row" role="group" aria-label="Dietary filters">
              {filters.map((item) => (
                <button
                  key={item}
                  className={`filter-chip ${filter === item ? "active" : ""}`}
                  onClick={() => setFilter(item)}
                >
                  {item === "All" ? "✦" : "＋"} {item}
                </button>
              ))}
              <span className="filter-note">
                Thoughtful choices, made easy
              </span>
            </div>

            {visibleRestaurants.length > 0 ? (
              <div className="restaurant-grid">
                {visibleRestaurants.map((restaurant, index) => (
                  <article className="restaurant-card" key={restaurant.id}>
                    <button
                      className="card-image-button"
                      onClick={() => openRestaurant(restaurant)}
                      aria-label={`View ${restaurant.name}`}
                    >
                      <img src={restaurant.image} alt="" />
                      {index === 0 && (
                        <span className="card-badge">Local favourite</span>
                      )}
                      <span className="heart" aria-hidden="true">
                        ♡
                      </span>
                    </button>

                    <div className="card-content">
                      <div className="card-title-line">
                        <h3>{restaurant.name}</h3>
                        <span className="rating">★ {restaurant.rating}</span>
                      </div>
                      <p className="cuisine">{restaurant.cuisine}</p>
                      <div className="card-footer">
                        <span>{restaurant.time}</span>
                        <i>·</i>
                        <span>{money(restaurant.fee)} delivery</span>
                        <i>·</i>
                        <span>{restaurant.open ? "Open" : "Closed"}</span>
                      </div>
                      <button
                        className="view-menu"
                        onClick={() => openRestaurant(restaurant)}
                      >
                        View menu <span>→</span>
                      </button>
                    </div>
                  </article>
                ))}
              </div>
            ) : (
              <div className="empty-state">
                <span>⌕</span>
                <h3>No matches just yet</h3>
                <p>Try a different search or dietary filter.</p>
                <button
                  onClick={() => {
                    setQuery("");
                    setFilter("All");
                  }}
                >
                  Clear filters
                </button>
              </div>
            )}
          </section>
        </main>
      )}

      <footer className="footer">
        <span className="footer-brand">in the cuisine</span>
        <span>Good food brings us together.</span>
        <span>© 2026 In-The-Cuisine</span>
      </footer>

      {notice && (
        <div className="toast" role="status">
          {notice}
        </div>
      )}

      {cartOpen && (
        <div className="drawer-backdrop" onClick={() => setCartOpen(false)}>
          <aside
            className="cart-drawer"
            onClick={(event) => event.stopPropagation()}
            aria-label="Your cart"
          >
            <div className="drawer-heading">
              <div>
                <span className="eyebrow">YOUR ORDER</span>
                <h2>
                  Your bag <span>({itemCount})</span>
                </h2>
              </div>
              <button
                className="close-button"
                onClick={() => setCartOpen(false)}
                aria-label="Close cart"
              >
                ×
              </button>
            </div>

            {cart.length > 0 && cartRestaurant ? (
              <>
                <p className="cart-from">
                  From <strong>{cartRestaurant.name}</strong>
                </p>

                <div className="cart-items">
                  {cart.map((item) => (
                    <div className="cart-item" key={item.id}>
                      <div>
                        <strong>{item.name}</strong>
                        <span>{money(item.price)}</span>
                      </div>
                      <div className="quantity">
                        <button
                          onClick={() => changeQuantity(item.id, -1)}
                          aria-label={`Remove one ${item.name}`}
                        >
                          −
                        </button>
                        <span>{item.quantity}</span>
                        <button
                          onClick={() => changeQuantity(item.id, 1)}
                          aria-label={`Add one ${item.name}`}
                        >
                          +
                        </button>
                      </div>
                    </div>
                  ))}
                </div>

                <div className="cart-summary">
                  <div>
                    <span>Subtotal</span>
                    <span>{money(subtotal)}</span>
                  </div>
                  <div>
                    <span>Delivery</span>
                    <span>{money(deliveryFee)}</span>
                  </div>
                  <div className="total">
                    <strong>Total</strong>
                    <strong>{money(subtotal + deliveryFee)}</strong>
                  </div>
                </div>

                <button
                  className="checkout-button"
                  onClick={() =>
                    setNotice(
                      "Checkout will connect to the order and payment APIs.",
                    )
                  }
                >
                  Continue to checkout <span>→</span>
                </button>
                <p className="checkout-note">
                  Delivery address and payment are confirmed at checkout.
                </p>
              </>
            ) : (
              <div className="empty-cart">
                <span>♧</span>
                <h3>Your bag is taking a break</h3>
                <p>Add a dish from a local restaurant to get started.</p>
                <button onClick={() => setCartOpen(false)}>
                  Explore restaurants
                </button>
              </div>
            )}
          </aside>
        </div>
      )}
    </div>
  );
}
