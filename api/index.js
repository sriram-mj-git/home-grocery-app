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
const MAX_ITEM_QTY = 10;

/* ---------------- PASSWORD & TOKEN HELPERS ---------------- */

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

function clampQty(val) {
  const num = parseInt(val, 10) || 1;
  return Math.min(MAX_ITEM_QTY, Math.max(1, num));
}

function normalizeUserRole(role) {
  return role === "cart_readonly" ? "cart_readonly" : "user";
}

/* ---------------- MAIN SERVERLESS HANDLER ---------------- */

module.exports = async (req, res) => {
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");

  const path = (req.url || "").split("?")[0].replace(/^\/api/, "");
  const method = req.method;
  const body = req.body
    ? typeof req.body === "string"
      ? JSON.parse(req.body)
      : req.body
    : {};

  try {
    // 0. HEALTH CHECK
    if (path === "/health" && method === "GET") {
      await supabase.from("app_users").select("username").limit(1);
      return res.status(200).json({ ok: true });
    }

    // 1. LOGIN
    if (path === "/login" && method === "POST") {
      const username = (body.username || "").trim();
      const password = body.password || "";

      if (!username)
        return res
          .status(400)
          .json({ error: "Please enter a valid username." });

      const { data: user } = await supabase
        .from("app_users")
        .select("*")
        .eq("username", username)
        .single();

      if (!user) {
        return res
          .status(401)
          .json({
            error: "Invalid username! Only admin-added users can log in.",
          });
      }

      if (user.role === "admin") {
        if (!password) {
          return res.status(200).json({ requirePassword: true });
        }
        if (!verifyPassword(password, user.password_hash)) {
          return res.status(401).json({ error: "Invalid admin password!" });
        }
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
      return res
        .status(200)
        .json({ username: user.username, role: user.role, token });
    }

    // 2. FORGOT ADMIN PASSWORD RESET
    if (path === "/reset-admin-password" && method === "POST") {
      const { masterPassword, newPassword } = body;
      if (masterPassword !== MASTER_RESET_PASSWORD) {
        return res.status(403).json({ error: "Invalid Master Password!" });
      }
      if (!newPassword || !newPassword.trim()) {
        return res.status(400).json({ error: "New password cannot be empty." });
      }

      await supabase
        .from("app_users")
        .update({ password_hash: hashPassword(newPassword.trim()) })
        .eq("role", "admin");

      return res.status(200).json({ success: true });
    }

    // Auth guard for all routes below
    const currentUser = await getAuthenticatedUser(req.headers);
    if (!currentUser) {
      return res
        .status(401)
        .json({ error: "Unauthorized. Please log in again." });
    }

    // 3. GET FULL SYNCED STATE
    if (path === "/state" && method === "GET") {
      const [{ data: items, error: itemsErr }, { data: cart, error: cartErr }] =
        await Promise.all([
          supabase
            .from("grocery_items")
            .select("id, name, unit, price")
            .order("name", { ascending: true }),
          supabase.from("cart_items").select("item_id, cart_qty, checked"),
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
          inCart: Boolean(c),
          cartQty: c ? clampQty(c.cart_qty) : 1,
          checked: c ? Boolean(c.checked) : false,
        };
      });

      return res
        .status(200)
        .json({
          items: merged,
          role: currentUser.role,
          username: currentUser.username,
        });
    }

    // 4. CART: ADD / UPDATE QTY / TOGGLE CHECK / REMOVE (Blocked for cart_readonly)
    if (path === "/cart" && method === "POST") {
      if (currentUser.role === "cart_readonly") {
        return res
          .status(403)
          .json({ error: "Your account has read-only cart access." });
      }

      const { itemId, inCart, cartQty, checked } = body;
      if (!itemId) return res.status(400).json({ error: "Missing itemId" });

      if (!inCart) {
        const { error } = await supabase
          .from("cart_items")
          .delete()
          .eq("item_id", itemId);
        if (error) throw error;
      } else {
        const { error } = await supabase.from("cart_items").upsert({
          item_id: itemId,
          cart_qty: clampQty(cartQty),
          checked: Boolean(checked),
          updated_by: currentUser.username,
          updated_at: new Date().toISOString(),
        });
        if (error) throw error;
      }
      return res.status(200).json({ success: true });
    }

    // 5. CART: CLEAR ALL (Blocked for cart_readonly)
    if (path === "/cart/clear" && method === "POST") {
      if (currentUser.role === "cart_readonly") {
        return res
          .status(403)
          .json({ error: "Your account has read-only cart access." });
      }

      const { error } = await supabase
        .from("cart_items")
        .delete()
        .neq("item_id", "");
      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    /* ---------------- ADMIN-ONLY ENDPOINTS ---------------- */

    if (currentUser.role !== "admin") {
      return res.status(403).json({ error: "Admin privileges required." });
    }

    // 6. SAVE / UPDATE CATALOG ITEM
    if (path === "/items" && method === "POST") {
      const { id, name, unit, price } = body;
      if (!id || !name)
        return res
          .status(400)
          .json({ error: "Item ID and Name are required." });

      const { error } = await supabase.from("grocery_items").upsert({
        id,
        name: name.trim(),
        unit: (unit || "").trim(),
        price: Math.max(0, Number(price) || 0),
        updated_at: new Date().toISOString(),
      });

      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    // 7. DELETE CATALOG ITEM
    if (path.startsWith("/items/") && method === "DELETE") {
      const id = decodeURIComponent(path.replace("/items/", ""));
      const { error } = await supabase
        .from("grocery_items")
        .delete()
        .eq("id", id);
      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    // 8. LIST ALLOWED USERS (Includes role: "user" | "cart_readonly")
    if (path === "/users" && method === "GET") {
      const { data, error } = await supabase
        .from("app_users")
        .select("username, role")
        .in("role", ["user", "cart_readonly"])
        .order("username", { ascending: true });

      if (error) throw error;
      return res.status(200).json({ users: data || [] });
    }

    // 9. ADD OR EDIT USER (Supports role switching between "user" and "cart_readonly")
    if (path === "/users" && method === "POST") {
      const oldUsername = (body.oldUsername || "").trim();
      const newUsername = (body.newUsername || "").trim();
      const targetRole = normalizeUserRole(body.role);

      if (!newUsername)
        return res.status(400).json({ error: "Username cannot be empty." });

      const { data: existing } = await supabase
        .from("app_users")
        .select("username")
        .eq("username", newUsername)
        .single();

      if (existing && existing.username !== oldUsername) {
        return res
          .status(400)
          .json({ error: "Username already exists or is reserved!" });
      }

      if (oldUsername) {
        const { error } = await supabase
          .from("app_users")
          .update({ username: newUsername, role: targetRole })
          .eq("username", oldUsername)
          .in("role", ["user", "cart_readonly"]);
        if (error) throw error;
      } else {
        const { error } = await supabase
          .from("app_users")
          .insert({ username: newUsername, role: targetRole });
        if (error) throw error;
      }

      return res.status(200).json({ success: true });
    }

    // 10. DELETE USER
    if (path.startsWith("/users/") && method === "DELETE") {
      const uname = decodeURIComponent(path.replace("/users/", ""));
      const { error } = await supabase
        .from("app_users")
        .delete()
        .eq("username", uname)
        .in("role", ["user", "cart_readonly"]);

      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    // 11. CHANGE ADMIN PASSWORD
    if (path === "/admin-password" && method === "POST") {
      const newPassword = (body.newPassword || "").trim();
      if (!newPassword)
        return res.status(400).json({ error: "New password cannot be empty." });

      const { error } = await supabase
        .from("app_users")
        .update({ password_hash: hashPassword(newPassword) })
        .eq("role", "admin");

      if (error) throw error;
      return res.status(200).json({ success: true });
    }

    // 12. FULL BACKUP EXPORT
    if (path === "/backup" && method === "GET") {
      const [{ data: items }, { data: cart }, { data: users }] =
        await Promise.all([
          supabase
            .from("grocery_items")
            .select("id, name, unit, price")
            .order("name", { ascending: true }),
          supabase.from("cart_items").select("item_id, cart_qty, checked"),
          supabase
            .from("app_users")
            .select("username, role")
            .in("role", ["user", "cart_readonly"])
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
          inCart: Boolean(c),
          cartQty: c ? clampQty(c.cart_qty) : 1,
          checked: c ? Boolean(c.checked) : false,
        };
      });

      return res.status(200).json({
        groceries,
        allowedUsers: users || [],
      });
    }

    // 13. FULL BACKUP RESTORE
    if (path === "/restore" && method === "POST") {
      const groceryList = Array.isArray(body) ? body : body.groceries;
      if (!Array.isArray(groceryList)) {
        return res.status(400).json({ error: "Invalid backup JSON format." });
      }

      const validItems = groceryList
        .filter((i) => i && i.id && i.name)
        .map((i) => ({
          id: String(i.id),
          name: String(i.name).trim(),
          unit: i.unit ? String(i.unit).trim() : "",
          price: Math.max(0, Number(i.price) || 0),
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
          cart_qty: clampQty(i.cartQty),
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
          .map((u) => {
            if (typeof u === "string") {
              return { username: u.trim(), role: "user" };
            }
            if (u && typeof u.username === "string") {
              return {
                username: u.username.trim(),
                role: normalizeUserRole(u.role),
              };
            }
            return null;
          })
          .filter(
            (u) => u && u.username && u.username !== currentUser.username,
          );

        if (usersToInsert.length > 0) {
          await supabase
            .from("app_users")
            .upsert(usersToInsert, { onConflict: "username" });
        }
      }

      return res
        .status(200)
        .json({ success: true, restoredCount: validItems.length });
    }

    return res.status(404).json({ error: "Endpoint not found" });
  } catch (err) {
    return res
      .status(500)
      .json({ error: err.message || "Internal server error" });
  }
};
