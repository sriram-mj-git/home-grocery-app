const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
);

const MASTER_RESET_PASSWORD =
  process.env.MASTER_RESET_PASSWORD || "ThisAppWorksOnlyForMe";
const TOKEN_SECRET =
  process.env.TOKEN_SECRET ||
  process.env.SUPABASE_SERVICE_ROLE_KEY ||
  "fallback-secret-key";

const json = (statusCode, data) => ({
  statusCode,
  headers: {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  },
  body: JSON.stringify(data),
});

/* ---------------- PASSWORD HASHING & TOKEN HELPERS ---------------- */

function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(plain, salt, 64).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

function verifyPassword(plain, stored) {
  if (!stored) return false;
  if (!stored.startsWith("scrypt:")) {
    return plain === stored;
  }
  const [, salt, key] = stored.split(":");
  const derived = crypto.scryptSync(plain, salt, 64).toString("hex");
  return crypto.timingSafeEqual(
    Buffer.from(key, "hex"),
    Buffer.from(derived, "hex"),
  );
}

function signToken(payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyToken(authHeader) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.slice(7);
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  if (sig.length !== expectedSig.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expectedSig)))
    return null;

  try {
    return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

async function getAuthenticatedUser(headers) {
  const authHeader = headers.authorization || headers.Authorization;
  const decoded = verifyToken(authHeader);
  if (!decoded || !decoded.username) return null;

  const { data } = await supabase
    .from("app_users")
    .select("username, role")
    .eq("username", decoded.username)
    .single();

  return data || null;
}

/* ---------------- MAIN API HANDLER ---------------- */

exports.handler = async (event) => {
  const path = event.path.replace(/^\/(\.netlify\/functions\/api|api)/, "");
  const method = event.httpMethod;
  const body = event.body ? JSON.parse(event.body) : {};

  try {
    // 0. HEALTH CHECK (Keep-alive endpoint for free-tier Supabase)
    if (path === "/health" && method === "GET") {
      await supabase.from("app_users").select("username").limit(1);
      return json(200, { ok: true });
    }

    // 1. LOGIN
    if (path === "/login" && method === "POST") {
      const username = (body.username || "").trim();
      const password = body.password || "";

      if (!username)
        return json(400, { error: "Please enter a valid username." });

      const { data: user } = await supabase
        .from("app_users")
        .select("*")
        .eq("username", username)
        .single();

      if (!user) {
        return json(401, {
          error: "Invalid username! Only admin-added users can log in.",
        });
      }

      if (user.role === "admin") {
        if (!password) {
          return json(200, { requirePassword: true });
        }
        if (!verifyPassword(password, user.password_hash)) {
          return json(401, { error: "Invalid admin password!" });
        }
        // Automatically upgrade initial plain-text password to scrypt hash
        if (!user.password_hash.startsWith("scrypt:")) {
          await supabase
            .from("app_users")
            .update({ password_hash: hashPassword(password) })
            .eq("username", user.username);
        }
      }

      const token = signToken({
        username: user.username,
        role: user.role,
        iat: Date.now(),
      });
      return json(200, {
        username: user.username,
        role: user.role,
        token,
      });
    }

    // 2. FORGOT ADMIN PASSWORD RESET
    if (path === "/reset-admin-password" && method === "POST") {
      const { masterPassword, newPassword } = body;
      if (masterPassword !== MASTER_RESET_PASSWORD) {
        return json(403, { error: "Invalid Master Password!" });
      }
      if (!newPassword || !newPassword.trim()) {
        return json(400, { error: "New password cannot be empty." });
      }

      await supabase
        .from("app_users")
        .update({ password_hash: hashPassword(newPassword.trim()) })
        .eq("role", "admin");

      return json(200, { success: true });
    }

    // All routes below require a valid session token
    const currentUser = await getAuthenticatedUser(event.headers);
    if (!currentUser) {
      return json(401, { error: "Unauthorized. Please log in again." });
    }

    // 3. GET FULL SYNCED STATE (Catalog + Cart)
    if (path === "/state" && method === "GET") {
      const [{ data: items, error: itemsErr }, { data: cart, error: cartErr }] =
        await Promise.all([
          supabase
            .from("grocery_items")
            .select("*")
            .order("name", { ascending: true }),
          supabase.from("cart_items").select("*"),
        ]);

      if (itemsErr) throw itemsErr;
      if (cartErr) throw cartErr;

      const cartMap = new Map((cart || []).map((c) => [c.item_id, c]));
      const merged = (items || []).map((item) => {
        const c = cartMap.get(item.id);
        return {
          id: item.id,
          name: item.name,
          unit: item.unit || "",
          price: Number(item.price) || 0,
          defaultQty: item.default_qty || 1,
          image: item.image || "",
          inCart: Boolean(c),
          cartQty: c ? c.cart_qty : item.default_qty || 1,
          checked: c ? c.checked : false,
        };
      });

      return json(200, {
        items: merged,
        role: currentUser.role,
        username: currentUser.username,
      });
    }

    // 4. CART: ADD / UPDATE QTY / TOGGLE CHECK / REMOVE SINGLE ITEM
    if (path === "/cart" && method === "POST") {
      const { itemId, inCart, cartQty, checked } = body;
      if (!itemId) return json(400, { error: "Missing itemId" });

      if (!inCart) {
        const { error } = await supabase
          .from("cart_items")
          .delete()
          .eq("item_id", itemId);
        if (error) throw error;
      } else {
        const { error } = await supabase.from("cart_items").upsert({
          item_id: itemId,
          cart_qty: Math.max(1, Number(cartQty) || 1),
          checked: Boolean(checked),
          updated_by: currentUser.username,
          updated_at: new Date().toISOString(),
        });
        if (error) throw error;
      }
      return json(200, { success: true });
    }

    // 5. CART: CLEAR ALL
    if (path === "/cart/clear" && method === "POST") {
      const { error } = await supabase
        .from("cart_items")
        .delete()
        .neq("item_id", "");
      if (error) throw error;
      return json(200, { success: true });
    }

    /* ---------------- ADMIN-ONLY ENDPOINTS ---------------- */

    if (currentUser.role !== "admin") {
      return json(403, { error: "Admin privileges required." });
    }

    // 6. SAVE OR UPDATE CATALOG ITEM
    if (path === "/items" && method === "POST") {
      const { id, name, unit, price, defaultQty, image } = body;
      if (!id || !name)
        return json(400, { error: "Item ID and Name are required." });

      const { error } = await supabase.from("grocery_items").upsert({
        id,
        name: name.trim(),
        unit: (unit || "").trim(),
        price: Number(price) || 0,
        default_qty: Math.max(1, Number(defaultQty) || 1),
        image: image || "",
        updated_at: new Date().toISOString(),
      });

      if (error) throw error;
      return json(200, { success: true });
    }

    // 7. DELETE CATALOG ITEM
    if (path.startsWith("/items/") && method === "DELETE") {
      const id = decodeURIComponent(path.replace("/items/", ""));
      const { error } = await supabase
        .from("grocery_items")
        .delete()
        .eq("id", id);
      if (error) throw error;
      return json(200, { success: true });
    }

    // 8. LIST ALLOWED USERS
    if (path === "/users" && method === "GET") {
      const { data, error } = await supabase
        .from("app_users")
        .select("username")
        .eq("role", "user")
        .order("username", { ascending: true });

      if (error) throw error;
      return json(200, { users: (data || []).map((u) => u.username) });
    }

    // 9. ADD OR RENAME USER
    if (path === "/users" && method === "POST") {
      const oldUsername = (body.oldUsername || "").trim();
      const newUsername = (body.newUsername || "").trim();

      if (!newUsername)
        return json(400, { error: "Username cannot be empty." });

      const { data: existing } = await supabase
        .from("app_users")
        .select("username, role")
        .eq("username", newUsername)
        .single();

      if (existing && existing.username !== oldUsername) {
        return json(400, { error: "Username already exists or is reserved!" });
      }

      if (oldUsername) {
        const { error } = await supabase
          .from("app_users")
          .update({ username: newUsername })
          .eq("username", oldUsername)
          .eq("role", "user");
        if (error) throw error;
      } else {
        const { error } = await supabase
          .from("app_users")
          .insert({ username: newUsername, role: "user" });
        if (error) throw error;
      }

      return json(200, { success: true });
    }

    // 10. DELETE USER
    if (path.startsWith("/users/") && method === "DELETE") {
      const uname = decodeURIComponent(path.replace("/users/", ""));
      const { error } = await supabase
        .from("app_users")
        .delete()
        .eq("username", uname)
        .eq("role", "user");

      if (error) throw error;
      return json(200, { success: true });
    }

    // 11. CHANGE ADMIN PASSWORD
    if (path === "/admin-password" && method === "POST") {
      const newPassword = (body.newPassword || "").trim();
      if (!newPassword)
        return json(400, { error: "New password cannot be empty." });

      const { error } = await supabase
        .from("app_users")
        .update({ password_hash: hashPassword(newPassword) })
        .eq("role", "admin");

      if (error) throw error;
      return json(200, { success: true });
    }

    // 12. FULL BACKUP EXPORT
    if (path === "/backup" && method === "GET") {
      const [{ data: items }, { data: cart }, { data: users }] =
        await Promise.all([
          supabase
            .from("grocery_items")
            .select("*")
            .order("name", { ascending: true }),
          supabase.from("cart_items").select("*"),
          supabase
            .from("app_users")
            .select("username")
            .eq("role", "user")
            .order("username", { ascending: true }),
        ]);

      const cartMap = new Map((cart || []).map((c) => [c.item_id, c]));
      const groceries = (items || []).map((item) => {
        const c = cartMap.get(item.id);
        return {
          id: item.id,
          name: item.name,
          unit: item.unit || "",
          price: Number(item.price) || 0,
          defaultQty: item.default_qty || 1,
          image: item.image || "",
          inCart: Boolean(c),
          cartQty: c ? c.cart_qty : item.default_qty || 1,
          checked: c ? c.checked : false,
        };
      });

      return json(200, {
        groceries,
        allowedUsers: (users || []).map((u) => u.username),
      });
    }

    // 13. FULL BACKUP RESTORE
    if (path === "/restore" && method === "POST") {
      const groceryList = Array.isArray(body) ? body : body.groceries;
      if (!Array.isArray(groceryList)) {
        return json(400, { error: "Invalid backup JSON format." });
      }

      const validItems = groceryList
        .filter((i) => i && i.id && i.name)
        .map((i) => ({
          id: String(i.id),
          name: String(i.name).trim(),
          unit: i.unit ? String(i.unit).trim() : "",
          price: typeof i.price === "number" ? i.price : Number(i.price) || 0,
          default_qty: Math.max(1, Number(i.defaultQty) || 1),
          image: typeof i.image === "string" ? i.image : "",
          updated_at: new Date().toISOString(),
        }));

      if (validItems.length > 0) {
        const { error: itemErr } = await supabase
          .from("grocery_items")
          .upsert(validItems);
        if (itemErr) throw itemErr;
      }

      const validCart = groceryList
        .filter((i) => i && i.id && i.inCart)
        .map((i) => ({
          item_id: String(i.id),
          cart_qty: Math.max(1, Number(i.cartQty) || Number(i.defaultQty) || 1),
          checked: Boolean(i.checked),
          updated_by: currentUser.username,
          updated_at: new Date().toISOString(),
        }));

      if (validCart.length > 0) {
        const { error: cartErr } = await supabase
          .from("cart_items")
          .upsert(validCart);
        if (cartErr) throw cartErr;
      }

      if (!Array.isArray(body) && Array.isArray(body.allowedUsers)) {
        const usersToInsert = body.allowedUsers
          .map((u) => String(u).trim())
          .filter((u) => Boolean(u) && u !== currentUser.username)
          .map((username) => ({ username, role: "user" }));

        if (usersToInsert.length > 0) {
          await supabase
            .from("app_users")
            .upsert(usersToInsert, { onConflict: "username" });
        }
      }

      return json(200, { success: true, restoredCount: validItems.length });
    }

    return json(404, { error: "Endpoint not found" });
  } catch (err) {
    return json(500, { error: err.message || "Internal server error" });
  }
};
